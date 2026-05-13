# pyscan

A simple, fast TCP connect port scanner written in Python. Scans a target network for open ports, grabs service banners, and exports results to CSV.

## Features

- Concurrent scanning via a thread pool
- Banner grabbing on open ports
- Common port mode (top 20 well-known ports)
- Custom port range support
- CSV output
- Clean interrupt handling with optional partial result saving
- Rust-inspired `Result` error handling — no scattered try/except

## Requirements

- Python 3.10+
- Dependencies:

```bash
pip install rich result
```

## Usage

```bash
python main.py [options]
```

### Options

| Flag | Long | Description | Default |
|------|------|-------------|---------|
| `-n` | `--network` | Target network in CIDR notation | `192.168.1.0/24` |
| `-p` | `--ports` | Port range in `START-END` format | `1-1023` |
| `-c` | `--common` | Scan only the 20 most common ports | Off |
| `-w` | `--workers` | Number of concurrent threads | `500` |
| `-o` | `--output` | Output CSV filename | `output.csv` |

### Examples

Scan your local network using common ports only:
```bash
python main.py -c
```

Scan a specific network with a custom port range:
```bash
python main.py -n 10.0.0.0/24 -p 1-65535
```

Scan with fewer threads and save to a custom file:
```bash
python main.py -n 192.168.1.0/24 -c -w 200 -o results.csv
```

## Output

Results are printed to the terminal and saved to a CSV file:

```
[+] 192.168.1.1:80 (HTTP) is open — banner: none
[+] 192.168.1.1:22 (SSH) is open — banner: SSH-2.0-OpenSSH_8.9
```

CSV format:

```
IP,Port,Service,Banner
192.168.1.1,80,HTTP,
192.168.1.1,22,SSH,SSH-2.0-OpenSSH_8.9
```

## Common Ports Reference

| Port | Service |
|------|---------|
| 21 | FTP |
| 22 | SSH |
| 23 | Telnet |
| 25 | SMTP |
| 53 | DNS |
| 80 | HTTP |
| 110 | POP3 |
| 111 | RPCbind |
| 135 | MS RPC |
| 139 | NetBIOS |
| 143 | IMAP |
| 389 | LDAP |
| 443 | HTTPS |
| 445 | SMB |
| 1433 | MSSQL |
| 1723 | PPTP |
| 3306 | MySQL |
| 3389 | RDP |
| 5900 | VNC |
| 8080 | HTTP-Alt |

## Notes

- Only scan networks you own or have explicit permission to scan
- Higher thread counts are faster but may trigger firewalls or exhaust OS socket limits — tune `-w` to your environment
- A timeout of 0.5s per connection is used by default; on slow networks you may get false negatives
- Pressing `Ctrl+C` during a scan will shut down cleanly and save any results collected so far
