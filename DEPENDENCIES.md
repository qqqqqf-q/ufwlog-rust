## 运行所需依赖

以下依赖已经写入 `Cargo.toml`，如需单独安装，可参考对应命令：

- `anyhow`：错误处理框架（`cargo add anyhow`）
- `czdb`：纯真数据库解析库（`cargo add czdb`）
- `ipdb`：IPIP `.ipdb` 格式解析库（`cargo add ipdb`）
- `lru`：缓存实现，用于 IP 查询结果缓存（`cargo add lru`）
- `maxminddb`：GeoLite2 数据库读取库（`cargo add maxminddb`）
- `memmap2`：日志文件内存映射（`cargo add memmap2`）
- `once_cell`：全局懒加载（`cargo add once_cell`）
- `pinyin`：中文转拼音（`cargo add pinyin`）
- `rand`：随机抽样（`cargo add rand`）
- `rayon`：并行处理（`cargo add rayon`）
- `regex`：日志解析用正则（`cargo add regex`）
- `unicode-width`：等宽输出计算（`cargo add unicode-width`）

## 数据文件

请将以下数据库文件放置在 `ufwlog/data` 目录，程序会按默认路径读取：

- `data/GeoLite2-City.mmdb`
- `data/ipipfree.ipdb`
- `data/cz88_public_v4.czdb`
- `data/cz88_public_v6.czdb`

如使用自定义路径，可在代码中调整常量 `GEO_LITE_PATH`、`IPDB_PATH`、`CZDB_V4_PATH`、`CZDB_V6_PATH`。
