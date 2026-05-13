#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Author: lzt
# Date: 2026-05-12
# Version: 1.0
# Description: 处理fscan1.8.4输出
import re
import time
import openpyxl
import sys
import os
import chardet
import openpyxl as p

from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE
from openpyxl.styles import Font, PatternFill, Alignment
from openpyxl.utils import get_column_letter
from chardet.universaldetector import UniversalDetector

# ── Service definitions for WeakPasswd parsing ──────────────────────────
# Services that always have a username field
USER_SERVICES = {'ftp', 'mysql', 'mssql', 'smb', 'rdp', 'postgres', 'ssh',
                 'oracle', 'mongodb'}
# Services that typically only have a password (no username)
PASSWD_ONLY_SERVICES = {'redis', 'memcached', 'smb2-shares'}


def get_encoding(file):
    with open(file, 'rb') as f:
        return chardet.detect(f.read())['encoding']


def get_encode_info(file):
    with open(file, 'rb') as f:
        return chardet.detect(f.read())['encoding']


def read_file(file):
    with open(file, 'rb') as f:
        return f.read()


def write_file(content, file):
    with open(file, 'wb') as f:
        f.write(content)


def convert_encode2utf8(file, original_encode, des_encode):
    file_content = read_file(file)
    file_decode = file_content.decode(original_encode, 'ignore')
    file_encode = file_decode.encode(des_encode)
    write_file(file_encode, file)


def OpenFile():
    file_name = getInput()
    datalist = []
    datastr = ''

    encode_info = get_encode_info(file_name)

    if encode_info == 'utf-8':
        with open(file_name, encoding='utf-8') as f:
            for i in f.readlines():
                datalist.append(i.strip())
        with open(file_name, encoding='utf-8') as f:
            datastr = f.read()
    else:
        convert_encode2utf8(file_name, encode_info, 'utf-8')
        with open(file_name, encoding='utf-8') as f:
            for i in f.readlines():
                datalist.append(i.strip())
        with open(file_name, encoding='utf-8') as f:
            datastr = f.read()

    return datalist, datastr


# ── Helper: extract IP and port from a URL ──────────────────────────────
def extract_ip_port(url):
    m = re.search(r'https?://(\d+\.\d+\.\d+\.\d+)(?::(\d+))?', url)
    if m:
        ip = m.group(1)
        port = m.group(2) or ('443' if url.startswith('https://') else '80')
        return ip, port
    return '', ''


# ── Sheet: OpenPort ─────────────────────────────────────────────────────
def OpenPort(datalist):
    sheetList = [['ip', 'port']]
    for line in datalist:
        p = re.findall(r'^\d[^\s]+', line)
        if not p:
            continue
        for u in p:
            ip_match = re.findall(r"\d+\.\d+\.\d+\.\d+", u)
            if not ip_match:
                continue
            port_match = re.findall(r"(?<=:)\d+", u)
            if port_match:
                sheetList.append([ip_match[0], port_match[0]])
    return sheetList


# ── Sheet: AliveIp ──────────────────────────────────────────────────────
def AliveIp(datalist):
    sheetList = [['IP段', '存活数量']]
    for line in datalist:
        m = re.findall(r"\[\*]\sLiveTop\s\d+\.\d+\.\d+\.\d+/\d+.*", line)
        if not m:
            continue
        for u in m:
            ip_duan = re.findall(r"\d+\.\d+\.\d+\.\d+/\d+", u)
            cnt = re.findall(r"\d+$", u)
            if ip_duan and cnt:
                sheetList.append([ip_duan[0], cnt[0]])
    return sheetList


# ── Sheet: OsList ───────────────────────────────────────────────────────
def Oslist(datalist):
    replaceList = ["[*]", '\t', "\x01", '\x02']
    sheetList = [['ip', 'os']]
    for line in datalist:
        m = re.findall(r"\[\*]\s\d+\.\d+\.\d+\.\d+.*", line)
        if not m:
            continue
        for u in m:
            ip_match = re.findall(r"\d+\.\d+\.\d+\.\d+", u)
            if not ip_match:
                continue
            ip = ip_match[0]
            os_str = u
            for q in replaceList:
                os_str = os_str.replace(q, "")
            os_str = os_str.replace(ip, '').strip()
            sheetList.append([ip, os_str])
    return sheetList


# ── Sheet: Bug_ExpList ──────────────────────────────────────────────────
def Bug_ExpList(datalist):
    sheetList = [['ip', 'bug_exp']]
    for line in datalist:
        p = re.findall(r"\[\+]\s\d+\.\d+\.\d+\.\d+.*", line)
        new_p = re.findall(r"\[\+]\s\w+-.*", line)
        for u in p:
            ip_match = re.findall(r"\d+\.\d+\.\d+\.\d+", u)
            if ip_match:
                bug = u.replace(ip_match[0], '').replace("[+]", "").replace('\t', '').strip()
                sheetList.append([ip_match[0], bug])
        for u in new_p:
            ip_match = re.findall(r"\d+\.\d+\.\d+\.\d+", u)
            if ip_match:
                bug = u.replace(ip_match[0], '').replace("[+]", "").strip()
                sheetList.append([ip_match[0], bug])
    return sheetList


# ── Sheet: Bug_PocList (added ip, port columns) ─────────────────────────
def Bug_PocList(datalist):
    sheetList = [['ip', 'port', 'url', 'bug_poc']]
    for line in datalist:
        m = re.findall(r"\[\+].*poc-yaml[^\s].*", line)
        for u in m:
            url_match = re.findall(r"https?://\S+", u)
            bug_match = re.findall(r"poc-yaml.*", u)
            if url_match and bug_match:
                url = url_match[0]
                ip, port = extract_ip_port(url)
                sheetList.append([ip, port, url, bug_match[0]])
    return sheetList


# ── Sheet: Title (added ip, port columns) ───────────────────────────────
def GetTitle(datalist):
    sheetList = [['ip', 'port', 'url', 'code', 'len', 'title']]
    for line in datalist:
        m = re.findall(r'\[\*]\sWebTitle.*', line)
        for u in m:
            all_url = re.findall(r"https?://\S+", u)
            if not all_url:
                continue
            url = all_url[0]
            ip, port = extract_ip_port(url)

            code_m = re.findall(r'(?<=code:)\S+', u)
            code = code_m[0] if code_m else ''

            len_m = re.findall(r'(?<=len:)\d+', u)
            length = len_m[0] if len_m else ''

            title_m = re.findall(r'(?<=title:).*', u)
            title = title_m[0].strip() if title_m else ''

            sheetList.append([ip, port, url, code, length, title])
    return sheetList


# ── Sheet: WeakPasswd (fixed parsing, split user & passwd) ─────────────
def GetPassword(datalist):
    sheetList = [['ip', 'port', 'server', 'user', 'passwd']]
    services_re = '|'.join(
        list(USER_SERVICES) + list(PASSWD_ONLY_SERVICES)
    )

    for line in datalist:
        if not re.search(r'\[\+]', line):
            continue

        # Match: [+] service:ip:port:creds or [+] service ip:port creds
        m = re.match(
            r'\[\+\]\s+(' + services_re + r')[:\s]+'
            r'(\d+\.\d+\.\d+\.\d+)[:\s]+'
            r'(\d+)[:\s]+'
            r'(.+)',
            line, re.IGNORECASE
        )
        if not m:
            continue

        service = m.group(1).lower()
        ip = m.group(2)
        port = m.group(3)
        creds = m.group(4).strip()

        # Split credential into user and password
        if ':' in creds:
            # username:password  (use first colon only, password may contain colons)
            parts = creds.split(':', 1)
            user = parts[0].strip()
            passwd = parts[1].strip()
        else:
            # No colon → just password (redis, memcached, etc.)
            user = ''
            passwd = creds

        sheetList.append([ip, port, service, user, passwd])

    return sheetList


# ── Sheet: Finger (added ip, port columns) ──────────────────────────────
def FingerOut(datalist):
    sheetList = [['ip', 'port', 'url', 'finger']]
    for line in datalist:
        m = re.findall(r'.*InfoScan.*', line)
        for u in m:
            url_match = re.findall(r'https?://\S+', u)
            if not url_match:
                continue
            url = url_match[0]
            ip, port = extract_ip_port(url)
            finger = u.split(url)[-1].strip()
            sheetList.append([ip, port, url, finger])
    return sheetList


# ── Sheet: NetInfo ──────────────────────────────────────────────────────
def NetInfo(full_text):
    sheetList = [['Ip', 'Netinfo']]
    pattern = r'(.*NetInfo.*\n.*(\n.*\[->].*)+)'
    for m in re.findall(pattern, full_text):
        ip = re.findall(r'\[\*](\d+\.\d+\.\d+\.\d+)', m[0])
        netinfo_get = re.findall(r'((\n?.*\[->].*)+)', m[0])
        if ip and netinfo_get:
            sheetList.append([ip[0], netinfo_get[0][0]])
    return sheetList


# ── Sheet: NetBios ──────────────────────────────────────────────────────
def NetBios(full_text):
    sheetList = [['Ip', 'NetBios']]
    for m in re.findall(r'(.*NetBios.*)', full_text):
        ip = re.findall(r'(\d+\.\d+\.\d+\.\d+)', m)
        netbios = m
        if ip:
            sheetList.append([ip[0], netbios])
    return sheetList


# ── Sheet: Summary ──────────────────────────────────────────────────────
def CreateSummary(sheet_stats):
    sheetList = [['模块', '有效行数', '说明']]
    descriptions = {
        'OpenPort':     '探测到的开放端口',
        'AliveIp':      'IP段存活数量统计',
        'Bug_ExpList':  'EXP可利用漏洞',
        'Bug_PocList':  'POC可利用漏洞',
        'OsList':       '操作系统识别结果',
        'Title':        'Web服务标题探测',
        'WeakPasswd':   '弱口令/密码破解',
        'Finger':       '指纹/InfoScan识别',
        'NetInfo':      '网络接口信息',
        'NetBios':      'NetBIOS信息',
    }
    for name, count in sheet_stats:
        desc = descriptions.get(name, '')
        sheetList.append([name, count, desc])
    return sheetList


# ── Output: write .txt + populate Excel sheet ───────────────────────────
def OutPut(sheetname, sheetList):
    sheetName = wb.create_sheet(sheetname)

    input_filename = sys.argv[1].split(".txt")[0]
    output_folder = input_filename
    if not os.path.exists(output_folder):
        os.makedirs(output_folder)

    print(f"  [+] {sheetname:15s} → {len(sheetList) - 1:5d} 条")

    delimiter = "================{}================\n"
    output_path = os.path.join(output_folder, f"{input_filename}_{sheetname}.txt")

    with open(output_path, 'w', encoding='utf-8') as txt_file:
        txt_file.write(delimiter.format(sheetname))
        for row in sheetList:
            txt_file.write("\t".join(map(str, row)) + "\n")

    # Write to sheet
    for row_data in sheetList:
        try:
            sheetName.append(row_data)
        except openpyxl.utils.exceptions.IllegalCharacterError:
            row_data[-1] = ILLEGAL_CHARACTERS_RE.sub(r'', row_data[-1])
            sheetName.append(row_data)
        except Exception as e:
            print(f"    [!] err: {e}")

    # Header formatting
    col_count = len(sheetList[0])
    header_range = f"A1:{get_column_letter(col_count)}1"
    for row in sheetName[header_range]:
        for cell in row:
            cell.font = Font(size=12, bold=True)

    # Freeze header row
    sheetName.freeze_panes = 'A2'

    # Auto-fit column widths (sample first 100 rows for performance)
    for col_idx in range(1, col_count + 1):
        max_width = 0
        sample = min(len(sheetList), 100)
        for row_idx in range(sample):
            val = str(sheetList[row_idx][col_idx - 1])
            # Estimate width (CJK chars ~2x width)
            width = sum(2 if ord(c) > 127 else 1 for c in val)
            max_width = max(max_width, width)
        # Cap width and add padding
        set_width = min(max_width + 3, 60)
        sheetName.column_dimensions[get_column_letter(col_idx)].width = max(set_width, 8)

    # Alternate row shading for readability
    light_fill = PatternFill(start_color="EBF1FA", end_color="EBF1FA", fill_type="solid")
    for row_idx in range(2, len(sheetList) + 1):  # skip header
        if row_idx % 2 == 0:
            for col_idx in range(1, col_count + 1):
                sheetName.cell(row=row_idx, column=col_idx).fill = light_fill

    return len(sheetList) - 1  # return row count for summary


def getInput():
    if len(sys.argv) != 2:
        print("\n[*] fscan 结果整理脚本，输出 .xlsx 文件\n")
        print("用法:  ./fscan2excel result.txt\n")
        sys.exit(0)
    if not os.path.exists(sys.argv[1]):
        print(f"[!] 文件不存在: {sys.argv[1]}")
        sys.exit(1)
    return sys.argv[1]


if __name__ == "__main__":
    list1, str1 = OpenFile()
    wb = openpyxl.Workbook()

    print("\n[*] 正在处理各模块...\n")

    # Parse all sheets, track row counts for summary
    stats = []

    stats.append(('OpenPort',     OutPut('OpenPort',     OpenPort(list1))))
    stats.append(('AliveIp',      OutPut('AliveIp',      AliveIp(list1))))
    stats.append(('Bug_ExpList',  OutPut('Bug_ExpList',  Bug_ExpList(list1))))
    stats.append(('Bug_PocList',  OutPut('Bug_PocList',  Bug_PocList(list1))))
    stats.append(('OsList',       OutPut('OsList',       Oslist(list1))))
    stats.append(('Title',        OutPut('Title',        GetTitle(list1))))
    stats.append(('WeakPasswd',   OutPut('WeakPasswd',   GetPassword(list1))))
    stats.append(('Finger',       OutPut('Finger',       FingerOut(list1))))
    stats.append(('NetInfo',      OutPut('NetInfo',      NetInfo(str1))))
    stats.append(('NetBios',      OutPut('NetBios',      NetBios(str1))))

    # Insert Summary sheet at the beginning (index 0)
    summary_data = CreateSummary(stats)
    ws_summary = wb.create_sheet('Summary', 0)
    for row_data in summary_data:
        ws_summary.append(row_data)
    # Format Summary header
    for cell in ws_summary["A1:C1"]:
        for c in cell:
            c.font = Font(size=12, bold=True)
    ws_summary.freeze_panes = 'A2'
    ws_summary.column_dimensions['A'].width = 16
    ws_summary.column_dimensions['B'].width = 22
    ws_summary.column_dimensions['C'].width = 42

    # Remove default "Sheet" created by Workbook()
    if "Sheet" in wb.sheetnames:
        wb.remove(wb["Sheet"])

    # Save
    input_filename = sys.argv[1].split(".txt")[0]
    output_xlsx = f"{input_filename}_{time.strftime('%Y-%m-%d_%H-%M-%S', time.localtime())}.xlsx"
    wb.save(output_xlsx)

    # Print summary
    print(f"\n{'='*50}")
    print(f"  输出文件: {output_xlsx}")
    print(f"{'='*50}")
    for name, count in stats:
        print(f"  {name:15s} {count:5d} 条")
    print(f"{'='*50}")
    print(f"  共 {len(stats) + 1} 个工作表（含 Summary）")
    print(f"  分模块文本: {input_filename}/\n")
