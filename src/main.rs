use anyhow::{anyhow, Context, Result};
use lru::LruCache;
use maxminddb::geoip2;
use memchr::{memchr, memmem::Finder};
use memmap2::Mmap;
use once_cell::sync::OnceCell;
use pinyin::ToPinyin;
use rand::seq::SliceRandom;
use rand::thread_rng;
use rayon::prelude::*;
use std::cmp::{max, min};
use rustc_hash::FxHashMap;
use std::collections::{hash_map::Entry, BTreeMap};
use std::fs::{self, File};
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::time::{Duration, Instant};
use unicode_width::UnicodeWidthStr;

const MIN_CHUNK_SIZE: usize = 1 * 1024 * 1024;
const CZDB_KEY: &str = "VI+vuS/uHdhl+6ZZqxI+Uw==";
const GEO_LITE_PATH: &str = "data/GeoLite2-City.mmdb";
const IPDB_PATH: &str = "data/ipipfree.ipdb";
const CZDB_V4_PATH: &str = "data/cz88_public_v4.czdb";
const CZDB_V6_PATH: &str = "data/cz88_public_v6.czdb";
const IPV4_DISPLAY_LIMIT: usize = 1_145_141_919_810; // 与 Python 版本保持一致，实质上不限制
const IPV6_DISPLAY_LIMIT: usize = 100;

#[derive(Clone, Debug)]
struct Location {
    country: String,
    city: String,
}

impl Location {
    fn new(country: String, city: String) -> Self {
        Self { country, city }
    }

    fn unknown() -> Self {
        Self {
            country: "Unknown".to_string(),
            city: "Unknown".to_string(),
        }
    }

    fn unknown_cn() -> Self {
        Self {
            country: "未知".to_string(),
            city: "未知".to_string(),
        }
    }
}

enum SearchMode {
    Geoip,
    Czdb,
}

struct GeoIpResources {
    reader: Arc<maxminddb::Reader<Vec<u8>>>,
    ipdb: Arc<Mutex<ipdb::Reader>>,
}

struct CzdbResources {
    v4: Arc<czdb::Czdb>,
    v6: Arc<czdb::Czdb>,
}

static GEO_RESOURCES: OnceCell<GeoIpResources> = OnceCell::new();
static CZDB_RESOURCES: OnceCell<CzdbResources> = OnceCell::new();
static GEO_CACHE: OnceCell<Mutex<LruCache<String, Location>>> = OnceCell::new();
static CZDB_CACHE: OnceCell<Mutex<LruCache<String, Location>>> = OnceCell::new();
static SUPPRESS_DETAIL_OUTPUT: AtomicBool = AtomicBool::new(false);

fn suppress_details() -> bool {
    SUPPRESS_DETAIL_OUTPUT.load(Ordering::Relaxed)
}

fn set_suppress_details(value: bool) {
    SUPPRESS_DETAIL_OUTPUT.store(value, Ordering::Relaxed);
}

fn resolve_data_path(preferred: &str) -> Result<PathBuf> {
    let preferred_path = Path::new(preferred);
    if preferred_path.exists() {
        return Ok(preferred_path.to_path_buf());
    }

    let file_name = preferred_path
        .file_name()
        .ok_or_else(|| anyhow!("无效的资源路径: {}", preferred))?
        .to_owned();

    let mut bases: Vec<PathBuf> = Vec::new();
    if let Ok(env_dir) = std::env::var("UFWLOG_DATA_DIR") {
        bases.push(PathBuf::from(env_dir));
    }
    if let Ok(current_dir) = std::env::current_dir() {
        bases.push(current_dir);
    }
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(parent) = exe_path.parent() {
            bases.push(parent.to_path_buf());
        }
    }

    for base in &bases {
        for ancestor in base.ancestors() {
            let candidate = ancestor.join(preferred_path);
            if candidate.exists() {
                return Ok(candidate);
            }
            let alt = ancestor.join(&file_name);
            if alt.exists() {
                return Ok(alt);
            }
        }
    }

    Err(anyhow!(
        "无法定位数据文件: {}。请将文件放在 ./data 下，或设置 UFWLOG_DATA_DIR。",
        preferred
    ))
}

fn main() {
    if let Err(err) = run() {
        eprintln!("* 发生错误: {}", err);
    }
}

fn run() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let mut log_path: Option<PathBuf> = None;
    let mut suppress_details_flag = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-no-print" | "--no-print" => suppress_details_flag = true,
            _ if log_path.is_none() => log_path = Some(PathBuf::from(arg)),
            _ => {
                set_suppress_details(suppress_details_flag);
                println!("* 警告: 忽略无法识别的参数 {}", arg);
            }
        }
    }

    set_suppress_details(suppress_details_flag);
    let log_path = log_path.unwrap_or_else(|| PathBuf::from("ufw.log"));

    println!("* UFW日志分析工具 - 高性能版");
    println!("* 使用日志文件: {}", log_path.display());

    if !log_path.exists() {
        println!("* 错误: 找不到日志文件 {}", log_path.display());
        println!("* 提示: 您可以使用 'cargo run -- <日志文件路径>' 来指定日志文件");
        return Ok(());
    }

    query_ips(&log_path)?;
    Ok(())
}

fn query_ips(log_file_path: &Path) -> Result<()> {
    loop {
        let port_input = read_line("请输入要查询的端口号:")?;
        let port: u16 = match port_input.trim().parse() {
            Ok(value) if value >= 1 && value <= 65535 => value,
            _ => {
                println!("* 程序已退出");
                break;
            }
        };

        let mode_input = read_line("请输入IP数据库(1=IPIPFREE+GeoIP2,2=CZDB):")?;
        let search_mode = match mode_input.trim() {
            "1" => SearchMode::Geoip,
            "2" => SearchMode::Czdb,
            _ => {
                println!("* 程序已退出");
                break;
            }
        };

        let mut resource_duration = Duration::ZERO;
        let mut process_duration = Duration::ZERO;

        let resource_start = Instant::now();
        if let Err(e) = ensure_resources(&search_mode) {
            println!("* 数据库初始化失败: {}", e);
            continue;
        }
        resource_duration += resource_start.elapsed();

        let file_size = fs::metadata(log_file_path)
            .with_context(|| format!("无法获取日志文件大小: {}", log_file_path.display()))?
            .len();
        let size_mb = file_size as f64 / (1024.0 * 1024.0);
        let estimated_time = (size_mb / 100.0 * 10.0).round() / 10.0;

        println!("* 请等待读取...");
        println!("* 此日志的大小为: {:.2} MB", size_mb);
        println!("* 可能需要用时: {:.1} 秒", estimated_time);

        let mut processing_timer = Instant::now();

        let (mut unique_ipv4, mut unique_ipv6, total_lines) =
            match extract_ips_from_port(log_file_path, port) {
                Ok(result) => result,
                Err(e) => {
                    process_duration += processing_timer.elapsed();
                    println!("* 读取日志失败: {}", e);
                    continue;
                }
            };

        let all_ips: Vec<&String> = unique_ipv4.iter().chain(unique_ipv6.iter()).collect();
        let max_ip_length = all_ips
            .iter()
            .map(|ip| UnicodeWidthStr::width(ip.as_str()))
            .max()
            .unwrap_or(15);
        let ip_column_width = max(max_ip_length + 5, 20);
        let country_column_width = 25;
        let city_column_width = 20;

        let ipv4_count = unique_ipv4.len();
        let ipv6_count = unique_ipv6.len();
        let total_count = ipv4_count + ipv6_count;

        println!(
            "\n* 共找到 {} 个IP地址 (IPv4: {}, IPv6: {})",
            total_count, ipv4_count, ipv6_count
        );

        let mut process_count = total_count;
        let mut sample_size: Option<usize> = None;

        if total_count > 1000 {
            println!("* 警告: IP数量较大，可能需要较长时间处理");
            pause_timer(&mut processing_timer, &mut process_duration);
            let sample_choice = read_line("是否要处理部分IP进行抽样统计? (y/n):")?;
            resume_timer(&mut processing_timer);
            if sample_choice.trim().eq_ignore_ascii_case("y") {
                loop {
                    let prompt = format!(
                        "请输入抽样数量 (建议: {}):",
                        min(1000, total_count)
                    );
                    pause_timer(&mut processing_timer, &mut process_duration);
                    let sample_input = read_line(&prompt)?;
                    resume_timer(&mut processing_timer);
                    match sample_input.trim().parse::<usize>() {
                        Ok(value) if value >= 1 && value <= total_count => {
                            sample_size = Some(value);
                            break;
                        }
                        _ => println!("* 请输入1到{}之间的数字", total_count),
                    }
                }

                if let Some(size) = sample_size {
                    let mut rng = thread_rng();
                    if ipv4_count > 0 {
                        let ipv4_sample = min(
                            max((size * ipv4_count) / total_count, 1),
                            ipv4_count,
                        );
                        if ipv4_sample < unique_ipv4.len() {
                            unique_ipv4 = unique_ipv4
                                .choose_multiple(&mut rng, ipv4_sample)
                                .cloned()
                                .collect();
                        }
                    }

                    if ipv6_count > 0 {
                        let ipv6_sample = min(
                            size.saturating_sub(unique_ipv4.len()),
                            unique_ipv6.len(),
                        );
                        if ipv6_sample < unique_ipv6.len() {
                            unique_ipv6 = unique_ipv6
                                .choose_multiple(&mut rng, ipv6_sample)
                                .cloned()
                                .collect();
                        }
                    }

                    process_count = unique_ipv4.len() + unique_ipv6.len();
                    println!("* 将处理 {} 个IP地址进行抽样统计", process_count);
                }
            }
        }

        if !unique_ipv4.is_empty() {
            println!("正在查询IPv4地址位置信息，请稍候...");
        }
        let (ipv4_locations, ipv4_country_stats) =
            process_ip_in_parallel(&unique_ipv4, &search_mode)?;

        if !unique_ipv6.is_empty() {
            println!("\n正在查询IPv6地址位置信息，请稍候...");
        }
        let (ipv6_locations, ipv6_country_stats) =
            process_ip_in_parallel(&unique_ipv6, &search_mode)?;

        let suppress_detail_output = suppress_details();

        if !unique_ipv4.is_empty() {
            println!(
                "\n与端口 {} 相关的唯一IPv4地址及位置信息如下(共 {} 个IP):",
                port,
                unique_ipv4.len()
            );

            if suppress_detail_output {
                println!("* 已禁用IPv4详情输出 (-no-print)");
            } else {
                println!(
                    "{}{}{}",
                    pad_display("IP地址", ip_column_width),
                    pad_display("国家", country_column_width - 2),
                    pad_display("城市", city_column_width)
                );
                println!(
                    "{}",
                    "*".repeat(ip_column_width + country_column_width + city_column_width)
                );

                if unique_ipv4.len() <= IPV4_DISPLAY_LIMIT {
                    for ip in &unique_ipv4 {
                        if let Some(loc) = ipv4_locations.get(ip) {
                            println!(
                                "{}",
                                format_ip_location(
                                    ip,
                                    loc,
                                    ip_column_width,
                                    country_column_width,
                                    city_column_width
                                )
                            );
                        }
                    }
                } else {
                    println!("* IP数量过多，仅显示前 {} 个", IPV4_DISPLAY_LIMIT);
                    for ip in unique_ipv4.iter().take(IPV4_DISPLAY_LIMIT) {
                        if let Some(loc) = ipv4_locations.get(ip) {
                            println!(
                                "{}",
                                format_ip_location(
                                    ip,
                                    loc,
                                    ip_column_width,
                                    country_column_width,
                                    city_column_width
                                )
                            );
                        }
                    }
                }

                println!(
                    "{}",
                    "*".repeat(ip_column_width + country_column_width + city_column_width)
                );
            }

            println!("\n查询完成，共有 {} 个IPv4地址访问此端口", ipv4_count);
            if sample_size.is_some() {
                println!("* 注意: 以上是基于 {} 个抽样IP的结果", unique_ipv4.len());
            }

            if !ipv4_country_stats.is_empty() {
                let mut sorted_stats: Vec<(String, usize)> =
                    ipv4_country_stats.into_iter().collect();
                sorted_stats.sort_by(|a, b| b.1.cmp(&a.1));
                println!("IPv4国家访问次数统计:");
                for (country, count) in sorted_stats {
                    let percentage =
                        (count as f64 / unique_ipv4.len().max(1) as f64) * 100.0;
                    println!("* {}: {} 次 ({:.1}%)", country, count, percentage);
                }
            }
        } else {
            println!("没有找到与端口 {} 相关的IPv4日志", port);
        }

        if !unique_ipv6.is_empty() {
            println!(
                "\n与端口 {} 相关的唯一IPv6地址及位置信息如下(共 {} 个IP):",
                port,
                unique_ipv6.len()
            );

            if suppress_detail_output {
                println!("* 已禁用IPv6详情输出 (-no-print)");
            } else {
                println!(
                    "{}{}{}",
                    pad_display("IP地址", ip_column_width),
                    pad_display("国家", country_column_width - 2),
                    pad_display("城市", city_column_width)
                );
                println!(
                    "{}",
                    "*".repeat(ip_column_width + country_column_width + city_column_width)
                );

                if unique_ipv6.len() <= IPV6_DISPLAY_LIMIT {
                    for ip in &unique_ipv6 {
                        if let Some(loc) = ipv6_locations.get(ip) {
                            println!(
                                "{}",
                                format_ip_location(
                                    ip,
                                    loc,
                                    ip_column_width,
                                    country_column_width,
                                    city_column_width
                                )
                            );
                        }
                    }
                } else {
                    println!("* IP数量过多，仅显示前 {} 个", IPV6_DISPLAY_LIMIT);
                    for ip in unique_ipv6.iter().take(IPV6_DISPLAY_LIMIT) {
                        if let Some(loc) = ipv6_locations.get(ip) {
                            println!(
                                "{}",
                                format_ip_location(
                                    ip,
                                    loc,
                                    ip_column_width,
                                    country_column_width,
                                    city_column_width
                                )
                            );
                        }
                    }
                }

                println!(
                    "{}",
                    "*".repeat(ip_column_width + country_column_width + city_column_width)
                );
            }

            println!("\n查询完成，共有 {} 个IPv6地址访问此端口", ipv6_count);
            if sample_size.is_some() {
                println!("* 注意: 以上是基于 {} 个抽样IP的结果", unique_ipv6.len());
            }

            if !ipv6_country_stats.is_empty() {
                let mut sorted_stats: Vec<(String, usize)> =
                    ipv6_country_stats.into_iter().collect();
                sorted_stats.sort_by(|a, b| b.1.cmp(&a.1));
                println!("IPv6国家访问次数统计:");
                for (country, count) in sorted_stats {
                    let percentage =
                        (count as f64 / unique_ipv6.len().max(1) as f64) * 100.0;
                    println!("* {}: {} 次 ({:.1}%)", country, count, percentage);
                }
            }
        } else {
            println!("\n没有找到与端口 {} 相关的IPv6日志", port);
        }

        if !unique_ipv4.is_empty() && !unique_ipv6.is_empty() {
            println!("\n总体国家访问次数统计:");
            let mut combined: FxHashMap<String, usize> = FxHashMap::default();
            for loc in ipv4_locations.values() {
                *combined.entry(loc.country.clone()).or_insert(0) += 1;
            }
            for loc in ipv6_locations.values() {
                *combined.entry(loc.country.clone()).or_insert(0) += 1;
            }

            let mut combined_stats: Vec<(String, usize)> =
                combined.into_iter().collect();
            combined_stats.sort_by(|a, b| b.1.cmp(&a.1));

            for (country, count) in combined_stats {
                let percentage = (count as f64 / process_count.max(1) as f64) * 100.0;
                println!("* {}: {} 次 ({:.1}%)", country, count, percentage);
            }
        }

        pause_timer(&mut processing_timer, &mut process_duration);
        let total_duration = resource_duration + process_duration;
        let resource_secs = round_one_decimal(resource_duration.as_secs_f64());
        let process_secs = round_one_decimal(process_duration.as_secs_f64());
        let total_secs = round_one_decimal(total_duration.as_secs_f64());

        println!("\n* 资源加载用时: {:.1} 秒", resource_secs);
        println!("* 处理计算用时: {:.1} 秒", process_secs);
        println!("* 总耗时: {:.1} 秒", total_secs);

        let processing_seconds = process_duration.as_secs_f64();
        if processing_seconds > 0.0 {
            println!(
                "* 平均处理速度: {:.1} IP/秒",
                process_count as f64 / processing_seconds
            );
            println!(
                "* 平均日志行速率: {:.1} 行/秒",
                total_lines as f64 / processing_seconds
            );
        } else {
            println!("* 平均处理速度: {:.1} IP/秒", process_count as f64);
            println!("* 平均日志行速率: {:.1} 行/秒", total_lines as f64);
        }

        let cont = read_line("\n是否继续查询其他端口？(y/n):")?;
        if !cont.trim().eq_ignore_ascii_case("y") {
            println!("* 程序已退出");
            break;
        }
    }

    Ok(())
}

fn ensure_resources(mode: &SearchMode) -> Result<()> {
    match mode {
        SearchMode::Geoip => {
            GEO_RESOURCES.get_or_try_init(|| -> Result<GeoIpResources> {
                let geo_path = resolve_data_path(GEO_LITE_PATH)?;
                let reader = maxminddb::Reader::open_readfile(&geo_path).with_context(|| {
                    format!("无法打开GeoLite2数据库: {}", geo_path.display())
                })?;
                let ipdb_path = resolve_data_path(IPDB_PATH)?;
                let ipdb_reader = ipdb::Reader::open_file(&ipdb_path).with_context(|| {
                    format!("无法打开IPIP数据库: {}", ipdb_path.display())
                })?;
                Ok(GeoIpResources {
                    reader: Arc::new(reader),
                    ipdb: Arc::new(Mutex::new(ipdb_reader)),
                })
            })?;
            GEO_CACHE.get_or_init(|| {
                Mutex::new(LruCache::new(NonZeroUsize::new(10_000).unwrap()))
            });
        }
        SearchMode::Czdb => {
            CZDB_RESOURCES.get_or_try_init(|| -> Result<CzdbResources> {
                let v4_path = resolve_data_path(CZDB_V4_PATH)?;
                let v4 = czdb::Czdb::new(v4_path.to_string_lossy().as_ref(), CZDB_KEY)
                    .with_context(|| format!("无法打开CZDB v4数据库: {}", v4_path.display()))?;
                let v6_path = resolve_data_path(CZDB_V6_PATH)?;
                let v6 = czdb::Czdb::new(v6_path.to_string_lossy().as_ref(), CZDB_KEY)
                    .with_context(|| format!("无法打开CZDB v6数据库: {}", v6_path.display()))?;
                Ok(CzdbResources {
                    v4: Arc::new(v4),
                    v6: Arc::new(v6),
                })
            })?;
            CZDB_CACHE.get_or_init(|| {
                Mutex::new(LruCache::new(NonZeroUsize::new(10_000).unwrap()))
            });
        }
    }
    Ok(())
}

fn process_ip_in_parallel(
    ip_list: &[String],
    mode: &SearchMode,
) -> Result<(FxHashMap<String, Location>, FxHashMap<String, usize>)> {
    if ip_list.is_empty() {
        return Ok((FxHashMap::default(), FxHashMap::default()));
    }

    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    let max_workers = min(100, threads * 4)
        .max(1)
        .min(ip_list.len());

    let batch_size = max(1, ip_list.len() / max_workers);
    let batches: Vec<&[String]> = ip_list.chunks(batch_size).collect();
    let total_batches = batches.len() as f64;
    let progress = Arc::new(std::sync::atomic::AtomicUsize::new(0));

    let results: Vec<(FxHashMap<String, Location>, FxHashMap<String, usize>)> = batches
        .into_par_iter()
        .map_with(progress.clone(), |progress, batch| {
            let mut local_locations = FxHashMap::default();
            let mut local_stats = FxHashMap::default();

            for ip in batch.iter() {
                let location = match mode {
                    SearchMode::Geoip => get_location(ip),
                    SearchMode::Czdb => get_location_czdb(ip),
                };
                local_stats
                    .entry(location.country.clone())
                    .and_modify(|count| *count += 1)
                    .or_insert(1);
                local_locations.insert(ip.clone(), location);
            }

            let completed = progress.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            let percentage = (completed as f64 / total_batches) * 100.0;
            if !suppress_details() {
                print!(
                    "\r处理进度: {:.1}% ({}/{})",
                    percentage,
                    completed,
                    total_batches as usize
                );
                let _ = io::stdout().flush();
            }

            (local_locations, local_stats)
        })
        .collect();

    if !suppress_details() {
        println!();
    }

    let mut locations = FxHashMap::default();
    let mut stats = FxHashMap::default();

    for (loc_map, stat_map) in results {
        for (ip, location) in loc_map {
            locations.insert(ip, location);
        }
        for (country, count) in stat_map {
            stats
                .entry(country)
                .and_modify(|c| *c += count)
                .or_insert(count);
        }
    }

    Ok((locations, stats))
}

fn get_location(ip: &str) -> Location {
    if let Some(cache) = GEO_CACHE.get() {
        if let Ok(mut cache_guard) = cache.lock() {
            if let Some(location) = cache_guard.get(ip) {
                return location.clone();
            }
        }
    }

    let resources = match GEO_RESOURCES.get() {
        Some(res) => res,
        None => return Location::unknown(),
        };
    let ip_addr: IpAddr = match ip.parse() {
        Ok(addr) => addr,
        Err(_) => return Location::unknown(),
    };

    let city: geoip2::City = match resources.reader.lookup(ip_addr) {
        Ok(result) => result,
        Err(_) => return Location::unknown(),
    };

    let country_record = city.country.as_ref();
    let iso_code = country_record.and_then(|c| c.iso_code).map(|s| s.to_string());
    let country = pick_localized_name(
        country_record
            .and_then(|c| c.names.as_ref()),
        "Unknown",
    );
    let city_name = pick_localized_name(
        city.city.as_ref().and_then(|c| c.names.as_ref()),
        "Unknown",
    );

    let location = if matches!(iso_code.as_deref(), Some("CN"))
        && matches!(ip_addr, IpAddr::V4(_))
    {
        let refined_city = match resources.ipdb.lock() {
            Ok(db) => db
                .find(ip, "CN")
                .ok()
                .and_then(|result| result.get(1).map(|value| value.to_string())),
            Err(_) => None,
        };

        if let Some(city_cn) = refined_city {
            let city_pinyin = to_title_pinyin(&city_cn);
            let mut loc = Location::new("China".to_string(), city_pinyin);
            if loc.city == loc.country {
                loc.city = "Unknown".to_string();
            }
            loc
        } else {
            let mut loc = Location::new(country.clone(), city_name.clone());
            if loc.city == loc.country {
                loc.city = "Unknown".to_string();
            }
            loc
        }
    } else if matches!(iso_code.as_deref(), Some("HK" | "TW" | "MO")) {
        let mut loc = Location::new("China".to_string(), city_name.clone());
        if loc.city == loc.country {
            loc.city = "Unknown".to_string();
        }
        loc
    } else {
        let mut loc = Location::new(country.clone(), city_name.clone());
        if loc.city == loc.country {
            loc.city = "Unknown".to_string();
        }
        loc
    };

    if let Some(cache) = GEO_CACHE.get() {
        if let Ok(mut cache_guard) = cache.lock() {
            cache_guard.put(ip.to_string(), location.clone());
        }
    }

    location
}

fn get_location_czdb(ip: &str) -> Location {
    if let Some(cache) = CZDB_CACHE.get() {
        if let Ok(mut cache_guard) = cache.lock() {
            if let Some(location) = cache_guard.get(ip) {
                return location.clone();
            }
        }
    }

    let resources = match CZDB_RESOURCES.get() {
        Some(res) => res,
        None => return Location::unknown_cn(),
    };

    let ip_addr: IpAddr = match ip.parse() {
        Ok(addr) => addr,
        Err(_) => return Location::unknown_cn(),
    };

    let raw = match ip_addr {
        IpAddr::V4(_) => resources.v4.search(ip_addr),
        IpAddr::V6(_) => resources.v6.search(ip_addr),
    };

    let location = raw
        .as_deref()
        .map(parse_czdb_location)
        .unwrap_or_else(Location::unknown_cn);

    if let Some(cache) = CZDB_CACHE.get() {
        if let Ok(mut cache_guard) = cache.lock() {
            cache_guard.put(ip.to_string(), location.clone());
        }
    }

    location
}

fn pause_timer(timer: &mut Instant, acc: &mut Duration) {
    *acc += timer.elapsed();
}

fn resume_timer(timer: &mut Instant) {
    *timer = Instant::now();
}

fn round_one_decimal(value: f64) -> f64 {
    (value * 10.0).round() / 10.0
}

fn parse_czdb_location(raw: &str) -> Location {
    let mut parts = raw.split('\t');
    let first = parts.next().unwrap_or("").trim();
    let mut segments: Vec<&str> = first.split('–').collect();
    if segments.len() <= 1 {
        segments = first.split('-').collect();
    }

    let country = segments
        .first()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("未知")
        .to_string();
    let city = segments
        .last()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("未知")
        .to_string();

    if country == city {
        Location::new(country, "未知".to_string())
    } else {
        Location::new(country, city)
    }
}

fn pick_localized_name(
    names: Option<&BTreeMap<&str, &str>>,
    default: &str,
) -> String {
    names
        .and_then(|map| {
            map.get("en")
                .or_else(|| map.get("zh-CN"))
                .map(|value| value.trim().to_string())
        })
        .unwrap_or_else(|| default.to_string())
}

fn to_title_pinyin(text: &str) -> String {
    let mut syllables = Vec::new();
    for maybe in text.to_pinyin() {
        if let Some(pinyin) = maybe {
            let base = pinyin.plain();
            let mut chars = base.chars();
            if let Some(first) = chars.next() {
                let rest: String = chars.collect();
                let mut word = first.to_ascii_uppercase().to_string();
                word.push_str(&rest);
                syllables.push(word);
            }
        }
    }

    if syllables.is_empty() {
        "Unknown".to_string()
    } else {
        syllables.join("")
    }
}

fn format_ip_location(
    ip: &str,
    location: &Location,
    ip_column_width: usize,
    country_column_width: usize,
    city_column_width: usize,
) -> String {
    let ip_part = pad_display(ip, ip_column_width);
    let country_part = pad_display(&location.country, country_column_width);
    let city_part = pad_display(&location.city, city_column_width);
    format!("* {}{}{}", ip_part, country_part, city_part)
}

fn pad_display(text: &str, width: usize) -> String {
    let text_width = UnicodeWidthStr::width(text);
    if text_width >= width {
        text.to_string()
    } else {
        format!("{}{}", text, " ".repeat(width - text_width))
    }
}

fn read_line(prompt: &str) -> Result<String> {
    print!("{}", prompt);
    io::stdout().flush()?;
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    Ok(input.trim().to_string())
}

fn adaptive_chunk_size(total_len: usize) -> usize {
    if total_len == 0 {
        return MIN_CHUNK_SIZE;
    }
    let threads = rayon::current_num_threads().max(1);
    let per_thread = (total_len + threads - 1) / threads;
    per_thread.max(MIN_CHUNK_SIZE).min(total_len)
}

fn extract_ips_from_port(
    log_file_path: &Path,
    port: u16,
) -> Result<(Vec<String>, Vec<String>, usize)> {
    let file = File::open(log_file_path)
        .with_context(|| format!("无法打开日志文件: {}", log_file_path.display()))?;
    let mmap = unsafe { Mmap::map(&file).context("无法映射日志文件")? };
    let data = &mmap[..];
    if data.is_empty() {
        return Ok((Vec::new(), Vec::new(), 0));
    }

    let chunk_size = adaptive_chunk_size(data.len());
    let mut ranges =
        Vec::with_capacity((data.len() + chunk_size - 1) / chunk_size);
    let mut start = 0;
    while start < data.len() {
        let mut end = min(start + chunk_size, data.len());
        if end < data.len() {
            while end < data.len() && data[end - 1] != b'\n' {
                end += 1;
            }
            end = min(end, data.len());
        }
        ranges.push((start, end));
        start = end;
    }

    let results: Vec<_> = ranges
        .into_par_iter()
        .map(|(start, end)| {
            process_chunk(
                &data[start..end],
                start,
                port,
            )
        })
        .collect::<Result<Vec<_>>>()?;

    let estimated_ips = max(data.len() / 80, 16);
    let mut ipv4_positions: FxHashMap<Vec<u8>, usize> = FxHashMap::default();
    let mut ipv6_positions: FxHashMap<Vec<u8>, usize> = FxHashMap::default();
    ipv4_positions.reserve(estimated_ips);
    ipv6_positions.reserve(estimated_ips / 4 + 1);
    let mut total_lines = 0usize;

    for (v4_map, v6_map, lines) in results {
        for (ip, pos) in v4_map {
            match ipv4_positions.entry(ip) {
                Entry::Occupied(mut existing) => {
                    if pos < *existing.get() {
                        *existing.get_mut() = pos;
                    }
                }
                Entry::Vacant(empty) => {
                    empty.insert(pos);
                }
            }
        }
        for (ip, pos) in v6_map {
            match ipv6_positions.entry(ip) {
                Entry::Occupied(mut existing) => {
                    if pos < *existing.get() {
                        *existing.get_mut() = pos;
                    }
                }
                Entry::Vacant(empty) => {
                    empty.insert(pos);
                }
            }
        }
        total_lines += lines;
    }

    let mut ipv4_list: Vec<(Vec<u8>, usize)> = ipv4_positions.into_iter().collect();
    ipv4_list.sort_by_key(|(_, pos)| *pos);
    let mut ipv4_unique = Vec::with_capacity(ipv4_list.len());
    for (ip_bytes, _) in ipv4_list {
        // 安全：IP 字符串已通过 IPv4/IPv6 解析验证
        ipv4_unique.push(unsafe { String::from_utf8_unchecked(ip_bytes) });
    }

    let mut ipv6_list: Vec<(Vec<u8>, usize)> = ipv6_positions.into_iter().collect();
    ipv6_list.sort_by_key(|(_, pos)| *pos);
    let mut ipv6_unique = Vec::with_capacity(ipv6_list.len());
    for (ip_bytes, _) in ipv6_list {
        ipv6_unique.push(unsafe { String::from_utf8_unchecked(ip_bytes) });
    }

    Ok((ipv4_unique, ipv6_unique, total_lines))
}

fn process_chunk(
    chunk: &[u8],
    offset: usize,
    port: u16,
) -> Result<(FxHashMap<Vec<u8>, usize>, FxHashMap<Vec<u8>, usize>, usize)> {
    let mut ipv4_map: FxHashMap<Vec<u8>, usize> = FxHashMap::default();
    let mut ipv6_map: FxHashMap<Vec<u8>, usize> = FxHashMap::default();
    let line_count = chunk.iter().filter(|&&b| b == b'\n').count();
    let src_finder = Finder::new(b"SRC=");
    let dpt_finder = Finder::new(b"DPT=");

    let mut line_start = 0;
    while line_start < chunk.len() {
        let line_end = match memchr(b'\n', &chunk[line_start..]) {
            Some(pos) => line_start + pos + 1,
            None => chunk.len(),
        };
        let line = &chunk[line_start..line_end];

        if extract_port(line, &dpt_finder) != Some(port) {
            if line_end == chunk.len() {
                break;
            }
            line_start = line_end;
            continue;
        }

        if let Some((ip_bytes, src_pos)) = extract_ip(line, &src_finder) {
            if let Ok(ip_str) = std::str::from_utf8(ip_bytes) {
                let absolute_pos = offset + line_start + src_pos;
                if ip_str.contains(':') {
                    if ip_str.parse::<Ipv6Addr>().is_ok() {
                        let ip_vec = ip_bytes.to_vec();
                        match ipv6_map.entry(ip_vec) {
                            Entry::Occupied(mut existing) => {
                                if absolute_pos < *existing.get() {
                                    *existing.get_mut() = absolute_pos;
                                }
                            }
                            Entry::Vacant(slot) => {
                                slot.insert(absolute_pos);
                            }
                        }
                    }
                } else if ip_str.parse::<Ipv4Addr>().is_ok() {
                    let ip_vec = ip_bytes.to_vec();
                    match ipv4_map.entry(ip_vec) {
                        Entry::Occupied(mut existing) => {
                            if absolute_pos < *existing.get() {
                                *existing.get_mut() = absolute_pos;
                            }
                        }
                        Entry::Vacant(slot) => {
                            slot.insert(absolute_pos);
                        }
                    }
                }
            }
        }

        if line_end == chunk.len() {
            break;
        }
        line_start = line_end;
    }

    Ok((ipv4_map, ipv6_map, line_count))
}

fn extract_port(line: &[u8], finder: &Finder) -> Option<u16> {
    let pos = finder.find(line)?;
    let start = pos + b"DPT=".len();
    if start >= line.len() {
        return None;
    }
    let digits_len = line[start..]
        .iter()
        .take_while(|&&b| b.is_ascii_digit())
        .count();
    if digits_len == 0 {
        return None;
    }
    parse_port(&line[start..start + digits_len])
}

fn extract_ip<'a>(line: &'a [u8], finder: &Finder) -> Option<(&'a [u8], usize)> {
    let pos = finder.find(line)?;
    let start = pos + b"SRC=".len();
    if start >= line.len() {
        return None;
    }
    let ip_len = line[start..]
        .iter()
        .take_while(|&&b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .count();
    if ip_len == 0 {
        return None;
    }
    Some((&line[start..start + ip_len], pos))
}

fn parse_port(bytes: &[u8]) -> Option<u16> {
    std::str::from_utf8(bytes)
        .ok()
        .and_then(|s| s.parse::<u16>().ok())
}
