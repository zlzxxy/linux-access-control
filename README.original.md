# 纯 iptables 网站访问限制系统

本项目使用 C++17 管理 iptables 规则，不依赖 auditd、eBPF、LD_PRELOAD、代理或浏览器扩展。

## 功能

- 用户通过 `config.txt` 自定义受限制的 IPv4 地址和端口。
- 用户通过 `config.txt` 自定义多个限制时间段。
- 限制时间内拒绝指定目标，其他目标正常访问。
- 同时限制 TCP 和 UDP，避免 Edge/Chrome 通过 QUIC/HTTP3 绕过。
- 配置文件修改后最多约 2 秒自动生效。
- 使用 iptables 内核日志记录时间、UID、目标 IP、端口、协议和 `DENIED` 结果。
- 程序正常退出时自动清理自己创建的规则。

## 安装依赖

```bash
sudo apt update
sudo apt install -y g++ make iptables
```

## 编译

```bash
make clean
make
```

## 配置

```ini
TARGET=1.1.1.1:443
TARGET=127.0.0.1:8080

TIME=00:00-23:59
```

支持多个 `TARGET` 和多个 `TIME`，也支持跨午夜时间：

```ini
TIME=23:00-02:00
```

## 运行

```bash
sudo ./web_limit config.txt
```

程序运行期间规则生效，按 `Ctrl+C` 退出并自动清理。

## 浏览器验证

1. 保持默认配置中的：

```ini
TARGET=1.1.1.1:443
TIME=00:00-23:59
```

2. 正常启动 Edge 或 Chrome，不添加任何启动参数。
3. 在浏览器地址栏访问：

```text
https://1.1.1.1
```

该地址应访问失败。

4. 再访问一个未限制的网站，例如：

```text
https://www.baidu.com
```

未限制的网站应正常访问。

## 查看规则

```bash
sudo iptables -L WEB_LIMIT -n -v --line-numbers
```

每个目标应包含四条规则：

- TCP LOG
- TCP REJECT
- UDP LOG
- UDP REJECT

## 查看拦截日志

优先使用：

```bash
sudo journalctl -k -f | grep WEB_LIMIT_DENIED
```

部分系统可使用：

```bash
sudo dmesg -w | grep WEB_LIMIT_DENIED
```

典型日志包含：

```text
WEB_LIMIT_DENIED ... DST=1.1.1.1 ... PROTO=TCP ... DPT=443 UID=1000
```

其中：

- 日志时间由内核日志系统记录；
- `UID` 是访问用户；
- `DST` 是目标 IPv4；
- `DPT` 是目标端口；
- `PROTO` 是 TCP 或 UDP；
- `WEB_LIMIT_DENIED` 表示拦截结果为拒绝。

## 当前限制

- 只支持 IPv4。
- 系统按具体 IP 和端口限制，不直接按域名限制。
- 域名可能对应多个动态 IP，需要把实际使用的 IP 都加入配置。
- 纯 iptables 无法可靠记录访问进程的绝对路径。
- 程序被 `kill -9` 或机器断电时无法执行自动清理，可手动运行：

```bash
sudo iptables -D OUTPUT -j WEB_LIMIT 2>/dev/null || true
sudo iptables -F WEB_LIMIT 2>/dev/null || true
sudo iptables -X WEB_LIMIT 2>/dev/null || true
```
