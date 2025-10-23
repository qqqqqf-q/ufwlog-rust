## UFWlog-PortIPsift-RustRecode
从ufwlog中筛选出自定义port的所有访问IP和真实地址

## 使用方式
```bash
git clone https://github.com/qqqqqf-q/ufwlog-rust --depth 1
```
* 将你的ufw.log放在主文件夹下  
* 然后
```bash
cargo run --release
```

> 这个项目已经失去了Tool的意义,已经完全变成了BenchMark和测试优化算法的项目  
> 本来想作为Rust练手项目的,结果到最后一行代码没碰,全让ai写了  
> 这里感谢一下OpenAI CodeX GPT5-codex-medium的辛苦付出  

> Rust的语法感觉和Python好像,主要区别是强类型,感觉还挺不错的  
> 之后会成为我的第二开发语言