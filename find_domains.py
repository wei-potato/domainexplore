#!/usr/bin/env python3
"""
脚本功能：从目录下的CSV文件中筛选出指定开头和结尾的域名
"""

import csv
import re
import os
import argparse
import time
import requests
import threading
import socket
from pathlib import Path
from datetime import datetime, timedelta
from concurrent.futures import ThreadPoolExecutor, as_completed
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

# 尝试导入 whois 库
try:
    import whois
    HAS_WHOIS = True
except ImportError:
    HAS_WHOIS = False


class QueryLogger:
    """实时日志记录器，每条记录立即写入文件"""
    def __init__(self, filename):
        self.file = open(filename, 'w', encoding='utf-8')
        self.file.write(f"查询日志 - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        self.file.write("=" * 100 + "\n")
        self.lock = threading.Lock()

    def log(self, domain, result, status, extra=""):
        with self.lock:
            timestamp = datetime.now().strftime('%H:%M:%S')
            line = f"[{timestamp}] {domain:<40} | {result:<15} | {status}"
            if extra:
                line += f" | {extra}"
            self.file.write(line + "\n")
            self.file.flush()

    def section(self, title):
        with self.lock:
            self.file.write(f"\n--- {title} ---\n")
            self.file.flush()

    def close(self):
        self.file.close()

# 全局 Session（线程安全，带连接池）
_session = None
_session_lock = threading.Lock()

def get_session():
    """获取带连接池和重试机制的 Session（单例模式）"""
    global _session
    if _session is None:
        with _session_lock:
            if _session is None:
                _session = requests.Session()
                retry_strategy = Retry(
                    total=3,
                    backoff_factor=0.5,
                    status_forcelist=[429, 500, 502, 503, 504],
                    allowed_methods=["GET"]
                )
                adapter = HTTPAdapter(
                    max_retries=retry_strategy,
                    pool_connections=10,
                    pool_maxsize=20
                )
                _session.mount("https://", adapter)
                _session.mount("http://", adapter)
    return _session


class RateLimiter:
    """基于令牌桶的限流器"""
    def __init__(self, rate_per_second=10):
        self.rate = rate_per_second
        self.tokens = rate_per_second
        self.last_update = time.time()
        self.lock = threading.Lock()

    def acquire(self):
        with self.lock:
            now = time.time()
            self.tokens += (now - self.last_update) * self.rate
            self.tokens = min(self.tokens, self.rate)
            self.last_update = now

            if self.tokens >= 1:
                self.tokens -= 1
                return
            wait_time = (1 - self.tokens) / self.rate
            time.sleep(wait_time)
            self.tokens = 0


def extract_base_domain(domain):
    """提取基础域名（去掉www等前缀）"""
    # 移除可能的前缀如 www.
    domain = re.sub(r'^www\.', '', domain.lower())
    return domain

def get_rdap_endpoint(tld):
    """根据 TLD 返回对应的 RDAP 端点"""
    endpoints = {
        'com': 'https://rdap.verisign.com/com/v1/domain/',
        'net': 'https://rdap.verisign.com/net/v1/domain/',
        'org': 'https://rdap.org/domain/',
        'io': 'https://rdap.nic.io/domain/',
        'co': 'https://rdap.nic.co/domain/',
        'xyz': 'https://rdap.centralnic.com/xyz/domain/',
    }
    return endpoints.get(tld, 'https://rdap.org/domain/')


def get_whois_registration_date(domain, timeout=5):
    """
    通过 WHOIS 查询域名注册时间（备选方案）

    Returns:
        tuple: (reg_date, error_reason) - 成功时 error_reason 为 None
    """
    if not HAS_WHOIS:
        return (None, "whois未安装")

    # 设置 socket 超时
    old_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)

    try:
        w = whois.whois(domain)
        creation_date = w.creation_date

        if creation_date:
            # 处理返回列表的情况
            if isinstance(creation_date, list):
                creation_date = creation_date[0]
            # 处理 datetime 对象
            if isinstance(creation_date, datetime):
                return (creation_date.strftime('%Y-%m-%d'), None)
            # 处理字符串
            if isinstance(creation_date, str):
                return (creation_date[:10], None)

        return (None, "无注册时间")
    except socket.timeout:
        return (None, "whois超时")
    except Exception as e:
        error_msg = str(e)[:15] if str(e) else "whois失败"
        return (None, error_msg)
    finally:
        # 恢复原来的超时设置
        socket.setdefaulttimeout(old_timeout)


def get_registration_date(domain):
    """
    通过 RDAP 查询域名注册时间，失败时降级到 WHOIS

    Returns:
        tuple: (reg_date, error_reason) - 成功时 error_reason 为 None
    """
    tld = domain.split('.')[-1].lower()
    endpoint = get_rdap_endpoint(tld)

    # 先尝试 RDAP 查询
    rdap_error = None
    try:
        session = get_session()
        response = session.get(f"{endpoint}{domain}", timeout=10)
        if response.status_code == 200:
            data = response.json()
            for event in data.get('events', []):
                if event.get('eventAction') == 'registration':
                    return (event.get('eventDate')[:10], None)  # 返回 YYYY-MM-DD
            rdap_error = "无注册事件"
        elif response.status_code == 404:
            rdap_error = "域名不存在"
        elif response.status_code == 429:
            rdap_error = "请求过频"
        else:
            rdap_error = f"HTTP {response.status_code}"
    except requests.exceptions.Timeout:
        rdap_error = "超时"
    except requests.exceptions.ConnectionError:
        rdap_error = "连接失败"
    except Exception as e:
        rdap_error = str(e)[:15]

    # RDAP 失败，尝试 WHOIS 备选
    if HAS_WHOIS and rdap_error:
        whois_date, whois_error = get_whois_registration_date(domain)
        if whois_date:
            return (whois_date, None)
        # WHOIS 也失败，返回原始 RDAP 错误
        return (None, f"{rdap_error}")

    return (None, rdap_error)


def query_domains_concurrent(domains, target_time, max_workers=5, rate_limit=10, suffix=None, logger=None):
    """
    并发查询域名注册时间

    Args:
        domains: 域名列表 [{'domain': 'example.com', ...}, ...]
        target_time: 目标时间（用于筛选）
        max_workers: 并发线程数
        rate_limit: 每秒最大请求数
        suffix: 后缀（如 'im'），指定后以后缀域名注册时间为准
        logger: QueryLogger 实例用于实时日志

    Returns:
        筛选后的域名列表
    """
    total = len(domains)
    rate_limiter = RateLimiter(rate_limit)
    completed = [0]
    stats = {'success': 0, 'failed': 0, 'filtered': 0}
    lock = threading.Lock()

    def query_task(item):
        rate_limiter.acquire()
        domain = item['domain']
        main_name = item['main_name']

        # 查询原域名
        orig_date, orig_error = get_registration_date(domain)
        item['registration_date'] = orig_date if orig_date else '查询失败'
        item['query_error'] = orig_error

        # 如果指定了后缀，查询后缀域名并以其为准
        if suffix:
            suffix_domain = f"{main_name}.{suffix}"
            item['suffix_domain'] = suffix_domain
            suffix_date, suffix_error = get_registration_date(suffix_domain)
            item['suffix_reg_date'] = suffix_date if suffix_date else f"失败({suffix_error})"
            item['suffix_error'] = suffix_error

            # 以后缀域名为成功条件
            check_date = suffix_date
            check_error = suffix_error
            display_domain = suffix_domain
        else:
            check_date = orig_date
            check_error = orig_error
            display_domain = domain

        with lock:
            completed[0] += 1
            if check_date:
                stats['success'] += 1
                if is_within_date_range(check_date, target_time):
                    stats['filtered'] += 1
                    status = f"✓ {check_date}"
                    log_status = "符合"
                else:
                    status = f"✗ {check_date}"
                    log_status = "不符合"
            else:
                stats['failed'] += 1
                status = f"? {check_error}"
                log_status = "失败"

            # 实时日志
            if logger:
                extra = f"原域名: {orig_date or orig_error}" if suffix else ""
                logger.log(display_domain, check_date or check_error, log_status, extra)

            print(f"\r进度: {completed[0]}/{total} (成功: {stats['success']}, "
                  f"符合: {stats['filtered']}, 失败: {stats['failed']}) "
                  f"最新: {display_domain[:25]}... {status}",
                  end='', flush=True)

        return item

    desc = f" (.{suffix}后缀为准)" if suffix else ""
    print(f"开始并发查询 {total} 个域名{desc} (线程: {max_workers}, 限流: {rate_limit}/秒)")
    start_time = time.time()

    if logger:
        logger.section(f"开始查询 {total} 个域名")

    # 使用超时保护防止卡住
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(query_task, item): item for item in domains}
        try:
            for future in as_completed(futures, timeout=300):  # 5分钟超时
                try:
                    future.result(timeout=30)  # 单个任务30秒超时
                except Exception as e:
                    item = futures[future]
                    print(f"\n警告: {item['domain']} 查询异常: {e}")
        except TimeoutError:
            print(f"\n警告: 部分查询超时，继续处理已完成的结果")

    elapsed = time.time() - start_time
    print(f"\n查询完成! 耗时: {elapsed:.1f}秒 (平均: {elapsed/total:.2f}秒/域名)")

    if logger:
        logger.section(f"查询完成 - 耗时 {elapsed:.1f}秒")

    # 重试失败的域名（以后缀为准判断失败）
    if suffix:
        failed_items = [item for item in domains if item.get('suffix_error')]
    else:
        failed_items = [item for item in domains if item.get('registration_date') == '查询失败']

    if failed_items:
        print(f"\n重试 {len(failed_items)} 个失败的域名...")
        if logger:
            logger.section(f"重试 {len(failed_items)} 个失败域名")

        retry_count = [0]
        retry_success = [0]

        def retry_task(item):
            rate_limiter.acquire()
            if suffix:
                domain = item['suffix_domain']
            else:
                domain = item['domain']

            reg_date, error_reason = get_registration_date(domain)

            with lock:
                retry_count[0] += 1
                if reg_date:
                    retry_success[0] += 1
                    if suffix:
                        item['suffix_reg_date'] = reg_date
                        item['suffix_error'] = None
                    else:
                        item['registration_date'] = reg_date
                        item['query_error'] = None
                    status = f"✓ {reg_date}"
                    log_status = "重试成功"
                else:
                    if suffix:
                        item['suffix_error'] = error_reason
                    else:
                        item['query_error'] = error_reason
                    status = f"✗ {error_reason}"
                    log_status = "重试失败"

                if logger:
                    logger.log(domain, reg_date or error_reason, log_status)

                print(f"\r重试进度: {retry_count[0]}/{len(failed_items)} (成功: {retry_success[0]}) - {domain[:25]}... {status}",
                      end='', flush=True)
            return item

        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {executor.submit(retry_task, item): item for item in failed_items}
            try:
                for future in as_completed(futures, timeout=120):
                    try:
                        future.result(timeout=20)
                    except Exception:
                        pass
            except TimeoutError:
                print(f"\n警告: 重试超时")

        print(f"\n重试完成! 成功恢复 {retry_success[0]} 个域名")

    # 筛选符合时间范围的域名（以后缀为准）
    filtered = []
    for item in domains:
        if suffix:
            # 后缀域名查询失败的也保留（显示在失败列表）
            suffix_date = item.get('suffix_reg_date', '')
            suffix_error = item.get('suffix_error')
            if suffix_error:
                filtered.append(item)  # 失败的
            elif suffix_date and not suffix_date.startswith('失败') and is_within_date_range(suffix_date, target_time):
                filtered.append(item)  # 符合条件的
        else:
            reg_date = item.get('registration_date')
            if reg_date == '查询失败':
                filtered.append(item)
            elif reg_date and is_within_date_range(reg_date, target_time):
                filtered.append(item)

    return filtered

def is_within_date_range(reg_date_str, target_date_str, months=1):
    """判断注册日期是否在目标日期的前后 N 个月内"""
    try:
        reg_date = datetime.strptime(reg_date_str, '%Y-%m-%d')
        target_date = datetime.strptime(target_date_str, '%Y-%m-%d')

        start = target_date - timedelta(days=30 * months)
        end = target_date + timedelta(days=30 * months)

        return start <= reg_date <= end
    except:
        return False


def find_matching_domains(csv_file, start_char, end_char):
    """
    读取CSV文件并找出以指定字符开头和结尾的域名

    Args:
        csv_file: CSV文件路径
        start_char: 开头字符
        end_char: 结尾字符

    Returns:
        符合条件的域名列表
    """
    matching_domains = []

    try:
        with open(csv_file, 'r', encoding='utf-8') as f:
            reader = csv.DictReader(f)

            for row in reader:
                domain = row['Domain'].strip().lower()
                base_domain = extract_base_domain(domain)

                # 提取主域名（不包含TLD）
                # 例如：thedogeworld.io -> thedogeworld
                domain_parts = base_domain.split('.')
                if len(domain_parts) >= 2:
                    main_name = domain_parts[0]  # 主域名部分

                    # 检查是否以指定字符开头和结尾
                    if main_name.startswith(start_char.lower()) and main_name.endswith(end_char.lower()):
                        matching_domains.append({
                            'domain': domain,
                            'main_name': main_name,
                            'ascore': row['Domain ascore'],
                            'links': row['Links'],
                            'first_seen': row['First seen'],
                            'last_seen': row['Last seen'],
                            'source_file': os.path.basename(csv_file)
                        })
    except Exception as e:
        print(f"警告：处理文件 {csv_file} 时出错: {e}")

    return matching_domains

def get_csv_files(directory):
    """
    获取目录下所有CSV文件

    Args:
        directory: 目录路径

    Returns:
        CSV文件路径列表
    """
    directory_path = Path(directory)
    if not directory_path.exists():
        raise FileNotFoundError(f"目录不存在: {directory}")

    if not directory_path.is_dir():
        raise NotADirectoryError(f"路径不是目录: {directory}")

    csv_files = list(directory_path.glob('*.csv'))
    return csv_files

def main():
    parser = argparse.ArgumentParser(
        description='从CSV文件中筛选以指定字符开头和结尾的域名',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
示例:
  %(prog)s -d . -s t -e h                    # 查找以't'开头'h'结尾的域名
  %(prog)s -d /path/to/csv -s a -e e         # 查找以'a'开头'e'结尾的域名
  %(prog)s --directory . --start g --end o   # 查找以'g'开头'o'结尾的域名
        '''
    )

    parser.add_argument('-d', '--directory',
                        default='.',
                        help='CSV文件所在目录 (默认: 当前目录)')
    parser.add_argument('-s', '--start',
                        required=True,
                        help='域名开头字符')
    parser.add_argument('-e', '--end',
                        required=True,
                        help='域名结尾字符')
    parser.add_argument('-o', '--output',
                        default='matching_domains.txt',
                        help='输出文件名 (默认: matching_domains.txt)')
    parser.add_argument('-t', '--time',
                        help='筛选注册时间（格式: YYYY-MM-DD，保留前后1个月内注册的域名）')
    parser.add_argument('-w', '--workers',
                        type=int, default=15,
                        help='并发线程数 (默认: 15)')
    parser.add_argument('-r', '--rate',
                        type=int, default=25,
                        help='每秒最大请求数 (默认: 25)')
    parser.add_argument('-x', '--suffix',
                        help='额外查询的后缀（如 org, im），查询主域名+新后缀的注册时间')

    args = parser.parse_args()

    start_char = args.start.lower()
    end_char = args.end.lower()
    directory = args.directory
    output_file = args.output

    print(f"正在查找以'{start_char}'开头、以'{end_char}'结尾的域名...")
    print(f"扫描目录: {os.path.abspath(directory)}\n")

    # 获取目录下所有CSV文件
    try:
        csv_files = get_csv_files(directory)
        if not csv_files:
            print(f"错误：目录 {directory} 中没有找到CSV文件")
            return

        print(f"找到 {len(csv_files)} 个CSV文件:")
        for csv_file in csv_files:
            print(f"  - {csv_file.name}")
        print()
    except Exception as e:
        print(f"错误: {e}")
        return

    # 处理所有CSV文件
    all_matching_domains = []
    for csv_file in csv_files:
        print(f"正在处理: {csv_file.name}...")
        matching_domains = find_matching_domains(csv_file, start_char, end_char)
        all_matching_domains.extend(matching_domains)
        if matching_domains:
            print(f"  找到 {len(matching_domains)} 个匹配域名")

    print()

    # 如果指定了时间参数，通过 RDAP 筛选注册时间
    target_time = args.time
    if target_time and all_matching_domains:
        # 先根据 first_seen 预筛选：域名不可能在被发现之后才注册
        # 所以 first_seen 必须在目标日期前1个月之后
        target_date = datetime.strptime(target_time, '%Y-%m-%d')
        earliest_date = target_date - timedelta(days=30)

        original_count = len(all_matching_domains)
        pre_filtered = []
        for item in all_matching_domains:
            try:
                first_seen = datetime.strptime(item['first_seen'], '%Y-%m-%d')
                if first_seen >= earliest_date:
                    pre_filtered.append(item)
            except:
                pre_filtered.append(item)  # 解析失败的保留

        all_matching_domains = pre_filtered
        print(f"根据首次发现时间预筛选：{original_count} -> {len(all_matching_domains)} 个域名")
        print(f"（跳过首次发现早于 {earliest_date.strftime('%Y-%m-%d')} 的域名）\n")

        if not all_matching_domains:
            print("预筛选后没有符合条件的域名")
        else:
            # 创建实时日志
            suffix_str = args.suffix.lower().lstrip('.') if args.suffix else None
            log_filename = f"query_log_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
            logger = QueryLogger(log_filename)
            print(f"实时日志文件: {log_filename}")

            print(f"正在通过 RDAP 查询域名注册时间，筛选 {target_time} 前后1个月内注册的域名...")
            if suffix_str:
                print(f"后缀模式: 以 .{suffix_str} 域名注册时间为准")
            print(f"共需查询 {len(all_matching_domains)} 个域名\n")

            # 使用并发查询（已集成后缀查询）
            all_matching_domains = query_domains_concurrent(
                all_matching_domains,
                target_time,
                max_workers=args.workers,
                rate_limit=args.rate,
                suffix=suffix_str,
                logger=logger
            )
            logger.close()
            print(f"\n筛选后剩余 {len(all_matching_domains)} 个域名\n")

    # 分组：成功查询的和查询失败的（以后缀域名为准）
    suffix_str = args.suffix.lower().lstrip('.') if args.suffix else None
    if target_time:
        if suffix_str:
            # 后缀模式：以后缀域名查询结果为准
            success_domains = [d for d in all_matching_domains if not d.get('suffix_error')]
            failed_domains = [d for d in all_matching_domains if d.get('suffix_error')]
        else:
            success_domains = [d for d in all_matching_domains if d.get('registration_date') != '查询失败']
            failed_domains = [d for d in all_matching_domains if d.get('registration_date') == '查询失败']
        # 各自按首次发现时间排序
        success_domains.sort(key=lambda x: x['first_seen'], reverse=True)
        failed_domains.sort(key=lambda x: x['first_seen'], reverse=True)
        # 成功的在前，失败的在后
        all_matching_domains = success_domains + failed_domains
    else:
        # 按首次发现时间排序（从晚到早，最新的在前）
        all_matching_domains.sort(key=lambda x: x['first_seen'], reverse=True)

    if all_matching_domains:
        if target_time:
            if suffix_str:
                # 后缀模式统计
                success_count = len([d for d in all_matching_domains if not d.get('suffix_error')])
                failed_count = len([d for d in all_matching_domains if d.get('suffix_error')])
                print(f"总共找到 {len(all_matching_domains)} 个域名 (成功: {success_count}, .{suffix_str}查询失败: {failed_count})\n")
            else:
                success_count = len([d for d in all_matching_domains if d.get('registration_date') != '查询失败'])
                failed_count = len(all_matching_domains) - success_count
                print(f"总共找到 {len(all_matching_domains)} 个符合条件的域名 (成功: {success_count}, 查询失败: {failed_count})\n")
        else:
            print(f"总共找到 {len(all_matching_domains)} 个符合条件的域名（按首次发现时间倒序，最新的在前）:\n")

        if target_time:
            if suffix_str:
                print(f"{'序号':<6} {'原域名':<25} {'原注册时间':<15} {'.'+suffix_str+'域名':<20} {'.'+suffix_str+'注册时间':<15} {'链接':<6}")
            else:
                print(f"{'序号':<6} {'域名':<35} {'注册时间':<15} {'首次发现':<15} {'链接数':<8}")
        else:
            print(f"{'序号':<6} {'域名':<35} {'首次发现':<15} {'来源文件':<30} {'链接数':<8}")
        print("-" * 110)

        printed_failed_header = False
        for idx, item in enumerate(all_matching_domains, 1):
            if target_time:
                if suffix_str:
                    # 后缀模式显示
                    suffix_error = item.get('suffix_error')
                    suffix_domain = item.get('suffix_domain', 'N/A')
                    suffix_reg = item.get('suffix_reg_date', 'N/A')
                    orig_reg = item.get('registration_date', 'N/A')

                    # 在后缀查询失败的域名前打印分隔线
                    if suffix_error and not printed_failed_header:
                        print("-" * 110)
                        print(f"{'':>6} {'--- 以下为 .' + suffix_str + ' 查询失败的域名 ---':<50}")
                        print("-" * 110)
                        printed_failed_header = True

                    print(f"{idx:<6} {item['domain']:<25} {orig_reg:<15} {suffix_domain:<20} {suffix_reg:<15} {item['links']:<6}")
                else:
                    reg_date = item.get('registration_date', 'N/A')
                    query_error = item.get('query_error')
                    # 显示失败原因
                    if reg_date == '查询失败' and query_error:
                        reg_display = f"失败({query_error})"
                    else:
                        reg_display = reg_date

                    # 在查询失败的域名前打印分隔线
                    if reg_date == '查询失败' and not printed_failed_header:
                        print("-" * 110)
                        print(f"{'':>6} {'--- 以下为查询失败的域名 ---':<35}")
                        print("-" * 110)
                        printed_failed_header = True

                    print(f"{idx:<6} {item['domain']:<35} {reg_display:<15} {item['first_seen']:<15} {item['links']:<8}")
            else:
                print(f"{idx:<6} {item['domain']:<35} {item['first_seen']:<15} "
                      f"{item['source_file']:<30} {item['links']:<8}")

        # 保存到文件
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(f"以'{start_char}'开头、以'{end_char}'结尾的域名列表（按首次发现时间倒序，最新的在前）\n")
            if target_time:
                f.write(f"注册时间筛选: {target_time} 前后1个月\n")
            if suffix_str:
                f.write(f"后缀查询: .{suffix_str}（以后缀域名注册时间为准）\n")
            f.write(f"总共找到: {len(all_matching_domains)} 个\n")
            f.write("=" * 100 + "\n\n")

            for idx, item in enumerate(all_matching_domains, 1):
                f.write(f"{idx}. {item['domain']}\n")
                f.write(f"   主域名: {item['main_name']}\n")
                if 'registration_date' in item:
                    reg_date = item['registration_date']
                    query_error = item.get('query_error')
                    if reg_date == '查询失败' and query_error:
                        f.write(f"   原域名注册时间: 查询失败 ({query_error})\n")
                    else:
                        f.write(f"   原域名注册时间: {reg_date}\n")
                if 'suffix_domain' in item:
                    suffix_error = item.get('suffix_error')
                    f.write(f"   后缀域名: {item['suffix_domain']}\n")
                    f.write(f"   后缀注册时间: {item['suffix_reg_date']}")
                    if suffix_error:
                        f.write(f" [查询失败]")
                    elif suffix_str:
                        f.write(f" [成功条件]")
                    f.write("\n")
                f.write(f"   Domain ascore: {item['ascore']}\n")
                f.write(f"   链接数: {item['links']}\n")
                f.write(f"   首次发现: {item['first_seen']}\n")
                f.write(f"   最后发现: {item['last_seen']}\n")
                f.write(f"   来源文件: {item['source_file']}\n")
                f.write("\n")

        print(f"\n结果已保存到: {output_file}")
    else:
        print(f"没有找到符合条件的域名（以'{start_char}'开头、以'{end_char}'结尾）")

if __name__ == "__main__":
    main()
