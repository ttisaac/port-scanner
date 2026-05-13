import socket
import csv
import argparse
from ipaddress import IPv4Network, IPv4Address
from concurrent.futures import ThreadPoolExecutor, as_completed
from result import Result, Ok, Err
from rich.progress import Progress, TimeElapsedColumn, BarColumn, TextColumn

COMMON_PORTS = {
    21:   'FTP',
    22:   'SSH',
    23:   'Telnet',
    25:   'SMTP',
    53:   'DNS',
    80:   'HTTP',
    110:  'POP3',
    111:  'RPCbind',
    135:  'MS RPC',
    139:  'NetBIOS',
    143:  'IMAP',
    389:  'LDAP',
    443:  'HTTPS',
    445:  'SMB',
    1433: 'MSSQL',
    1723: 'PPTP',
    3306: 'MySQL',
    3389: 'RDP',
    5900: 'VNC',
    8080: 'HTTP-Alt',
}

def parse_args():
    parser = argparse.ArgumentParser(
        description='Simple TCP connect port scanner',
        formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument(
        '-n', '--network',
        help='Target network in CIDR notation\nExample: 192.168.1.0/24',
        default='192.168.1.0/24'
    )
    parser.add_argument(
        '-p', '--ports',
        help='Port range to scan as START-END\nExample: 1-1023\nIgnored if --common is set',
        default='1-1023'
    )
    parser.add_argument(
        '-c', '--common',
        help='Scan only the 20 most common ports instead of a range',
        action='store_true'
    )
    parser.add_argument(
        '-w', '--workers',
        help='Number of concurrent threads (default: 500)',
        type=int,
        default=500
    )
    parser.add_argument(
        '-o', '--output',
        help='Output CSV filename (default: output.csv)',
        default='output.csv'
    )
    return parser.parse_args()

def parse_network(network: str) -> Result[list, str]:
    try:
        return Ok(list(IPv4Network(network).hosts()))
    except ValueError:
        return Err(f'Invalid network address: {network}')

def build_tasks(hosts, args) -> Result[list, str]:
    if args.common:
        ports = list(COMMON_PORTS.keys())
    else:
        try:
            start, end = (int(x) for x in args.ports.split('-'))
        except ValueError:
            return Err('Port range must be integers in START-END format')
        if start > end or start < 1 or end > 65535:
            return Err('Port range must be between 1-65535 and start must be less than end')
        ports = list(range(start, end + 1))
    return Ok([(host, port) for host in hosts for port in ports])

def scan_port(ip_address: IPv4Address, port: int):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.5)
        if sock.connect_ex((str(ip_address), port)) != 0:
            return None
        try:
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
        except (socket.timeout, OSError):
            banner = ''
        return (ip_address, port, banner)

def output_to_file(results, filename) -> Result[None, str]:
    try:
        with open(filename, 'w', newline='') as file:
            writer = csv.writer(file)
            writer.writerow(['IP', 'Port', 'Service', 'Banner'])
            writer.writerows(results)
        return Ok(None)
    except IOError as e:
        return Err(f'Failed to write output file: {e}')

def main():
    args = parse_args()

    hosts_result = parse_network(args.network)
    if hosts_result.is_err():
        print(f'[!] {hosts_result.err_value}')
        return

    tasks_result = build_tasks(hosts_result.ok_value, args)
    if tasks_result.is_err():
        print(f'[!] {tasks_result.err_value}')
        return

    tasks = tasks_result.ok_value
    scan_results = []

    with Progress(
        TextColumn('[bold blue]{task.description}'),
        BarColumn(),
        '[progress.percentage]{task.percentage:>3.0f}%',
        '•',
        TimeElapsedColumn()
    ) as progress:
        task_id = progress.add_task('[cyan]Scanning...', total=len(tasks))

        try:
            with ThreadPoolExecutor(max_workers=args.workers) as executor:
                futures = {
                    executor.submit(scan_port, host, port): (host, port)
                    for host, port in tasks
                }
                for future in as_completed(futures):
                    try:
                        result = future.result()
                    except Exception as e:
                        print(f'[ERROR] {e}')
                        continue
                    if result:
                        ip, port, banner = result
                        service = COMMON_PORTS.get(port, 'Unknown')
                        scan_results.append([ip, port, service, banner])
                    progress.update(task_id, advance=1)
        except KeyboardInterrupt:
            print('\n[!] Scan interrupted by user')
            executor.shutdown(wait=False, cancel_futures=True)
            if scan_results:
                output_to_file(scan_results, args.output)
                print(f'[*] Partial results saved to {args.output}')
            return

    for ip, port, service, banner in scan_results:
        print(f'[+] {ip}:{port} ({service}) is open — banner: {banner or "none"}')

    output_result = output_to_file(scan_results, args.output)
    if output_result.is_err():
        print(f'[!] {output_result.err_value}')
        return

    print(f'\n[*] Results saved to {args.output}')

if __name__ == '__main__':
    main()
