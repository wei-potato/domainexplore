#!/usr/bin/env python3
"""
脚本功能：从目录下的CSV文件中筛选出指定开头和结尾的域名
"""

import csv
import re
import os
import argparse
from pathlib import Path

def extract_base_domain(domain):
    """提取基础域名（去掉www等前缀）"""
    # 移除可能的前缀如 www.
    domain = re.sub(r'^www\.', '', domain.lower())
    return domain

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

    # 按首次发现时间排序（从晚到早，最新的在前）
    all_matching_domains.sort(key=lambda x: x['first_seen'], reverse=True)

    if all_matching_domains:
        print(f"总共找到 {len(all_matching_domains)} 个符合条件的域名（按首次发现时间倒序，最新的在前）:\n")
        print(f"{'序号':<6} {'域名':<35} {'首次发现':<15} {'来源文件':<30} {'链接数':<8}")
        print("-" * 110)

        for idx, item in enumerate(all_matching_domains, 1):
            print(f"{idx:<6} {item['domain']:<35} {item['first_seen']:<15} "
                  f"{item['source_file']:<30} {item['links']:<8}")

        # 保存到文件
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(f"以'{start_char}'开头、以'{end_char}'结尾的域名列表（按首次发现时间倒序，最新的在前）\n")
            f.write(f"总共找到: {len(all_matching_domains)} 个\n")
            f.write("=" * 100 + "\n\n")

            for idx, item in enumerate(all_matching_domains, 1):
                f.write(f"{idx}. {item['domain']}\n")
                f.write(f"   主域名: {item['main_name']}\n")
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
