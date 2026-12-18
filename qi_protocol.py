# -*- coding: utf-8 -*-
"""QI 无线充电协议解析（Qi Specification 2.3.1，Communications Protocol）。

这里只做纯文本/字节层面的解析，不依赖串口和 Tk：

* 一行日志形如 ``ASK 03 0A`` 或 ``FSK: 31 00 00 20``，标识符由用户配置；
* 根据 header 计算报文长度，校验 checksum；
* 按方向（ASK=接收端→发射端，FSK=发射端→接收端）查不同的头表，
  输出一句中文含义，供 log 框追加显示。

报文格式（规范第 8 章）：header(1) + message(N) + checksum(1)，
checksum = header 与 message 全部字节异或后取反。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

ASK = "ask"
FSK = "fsk"
DIRECTION_LABELS = {ASK: "ASK", FSK: "FSK"}

# 无标识符时可选的方向设置
DEFAULT_DIRECTIONS = ("auto", ASK, FSK)
DEFAULT_ASK_TAG = "ASK"
DEFAULT_FSK_TAG = "FSK"

# 负载功率档位（规范 Table 6）
_POWER_LEVELS = ("5 W", "8 W", "12 W", "15 W")


# ----------------------------------------------------------------------
# 报文长度 / 校验和
# ----------------------------------------------------------------------
def message_size(header: int) -> int:
    """由 header 推出 message 字节数（规范 8.1）。"""
    header &= 0xFF
    if header < 0x20:
        return 1
    if header < 0x80:
        return 2 + (header - 0x20) // 16
    if header < 0xE0:
        return 8 + (header - 0x80) // 8
    return 20 + (header - 0xE0) // 4


def compute_checksum(payload: bytes) -> int:
    """header+message 逐字节异或后取反。"""
    value = 0
    for byte in payload:
        value ^= byte
    return value ^ 0xFF


def crc16_aug_ccitt(data: bytes) -> int:
    """CRC-16/AUG-CCITT（WPID 使用）：poly 0x1021、初值 0x1D0F、不补零位。

    规范示例：0xAB 0xCD 0xEF 的 CRC 为 0x30A8；
    检验值：b"123456789" 的 CRC 为 0xE5CC。
    """
    crc = 0x1D0F
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


# ----------------------------------------------------------------------
# 头部名称表
# ----------------------------------------------------------------------
# header: (缩写, 中文名)
_ASK_HEADERS = {
    0x01: ("SIG", "信号强度"),
    0x02: ("EPT", "结束功率传输"),
    0x03: ("CE", "控制误差"),
    0x04: ("RP8", "接收功率（8 位）"),
    0x05: ("CHS", "充电状态"),
    0x06: ("PCH", "功率控制保持时间"),
    0x07: ("GRQ", "通用请求"),
    0x09: ("NEGO", "重新协商"),
    0x15: ("DSR", "数据流响应"),
    0x20: ("SRQ", "特定请求"),
    0x22: ("FOD", "异物检测状态"),
    0x25: ("ADC", "辅助数据控制"),
    0x31: ("RP", "接收功率（16 位）"),
    0x51: ("CFG", "配置"),
    0x54: ("WPID", "无线充电产品标识（高位）"),
    0x55: ("WPID", "无线充电产品标识（低位）"),
    0x71: ("ID", "标识"),
    0x81: ("XID", "扩展标识"),
}

_FSK_HEADERS = {
    0x00: ("NULL", "空报文"),
    0x25: ("ADC", "辅助数据控制"),
    0x30: ("ID", "发射端标识"),
    0x31: ("CAP", "发射端能力"),
    0x32: ("XCAP", "扩展能力"),
}

# 辅助数据 / 专有数据：header: (缩写, 第几包, 是否奇数包)
_ASK_STREAMS = {
    0x16: ("ADT", 1, False), 0x17: ("ADT", 1, True),
    0x18: ("PROP", 1, False), 0x19: ("PROP", 1, True),
    0x26: ("ADT", 2, False), 0x27: ("ADT", 2, True),
    0x28: ("PROP", 2, False), 0x29: ("PROP", 2, True),
    0x36: ("ADT", 3, False), 0x37: ("ADT", 3, True),
    0x38: ("PROP", 3, False),
    0x46: ("ADT", 4, False), 0x47: ("ADT", 4, True),
    0x48: ("PROP", 4, False),
    0x56: ("ADT", 5, False), 0x57: ("ADT", 5, True),
    0x58: ("PROP", 5, False),
    0x66: ("ADT", 6, False), 0x67: ("ADT", 6, True),
    0x68: ("PROP", 6, False),
    0x76: ("ADT", 7, False), 0x77: ("ADT", 7, True),
    0x78: ("PROP", 7, False),
    0x84: ("PROP", 8, False),
    0xA4: ("PROP", 12, False),
    0xC4: ("PROP", 16, False),
    0xE2: ("PROP", 20, False),
}

_FSK_STREAMS = {
    0x16: ("ADT", 1, False), 0x17: ("ADT", 1, True),
    0x1E: ("PROP", 1, False), 0x1F: ("PROP", 1, True),
    0x26: ("ADT", 2, False), 0x27: ("ADT", 2, True),
    0x2E: ("PROP", 2, False), 0x2F: ("PROP", 2, True),
    0x36: ("ADT", 3, False), 0x37: ("ADT", 3, True),
    0x3F: ("PROP", 3, False),
    0x46: ("ADT", 4, False), 0x47: ("ADT", 4, True),
    0x4F: ("PROP", 4, False),
    0x56: ("ADT", 5, False), 0x57: ("ADT", 5, True),
    0x5F: ("PROP", 5, False),
    0x66: ("ADT", 6, False), 0x67: ("ADT", 6, True),
    0x6F: ("PROP", 6, False),
    0x76: ("ADT", 7, False), 0x77: ("ADT", 7, True),
    0x7F: ("PROP", 7, False),
    0x8F: ("PROP", 9, False),
    0x98: ("ADT", 11, False), 0x99: ("ADT", 11, True),
    0xB8: ("ADT", 15, False), 0xB9: ("ADT", 15, True),
    0xE0: ("ADT", 19, False), 0xE1: ("ADT", 19, True),
    0xEC: ("ADT", 23, False), 0xED: ("ADT", 23, True),
    0xFC: ("ADT", 27, False), 0xFD: ("ADT", 27, True),
}

# 结束功率传输的原因（规范 Table 20）
_EPT_REASONS = {
    0x00: "无特定原因",
    0x01: "充电完成",
    0x02: "内部故障",
    0x03: "过温",
    0x04: "过压",
    0x05: "过流",
    0x06: "电池故障",
    0x08: "接收端无响应",
    0x0A: "协商中止",
    0x0B: "重启",
    0x0C: "重新 Ping",
    0x0D: "检测到 NFC 标签",
    0x0E: "发射端进行 NFC 处理",
    0x0F: "重新校准",
    0x10: "功率模式切换",
}

# 特定请求（规范 Table 37）
_SRQ_NAMES = {
    0x00: "结束协商",
    0x01: "保证负载功率",
    0x02: "接收功率报告",
    0x03: "FSK 配置",
    0x04: "参考功率",
    0x05: "重新 Ping 延时",
    0x06: "重新校准支持",
    0x07: "功率控制保持时间",
}

_DSR_NAMES = {
    0x00: "NAK 拒绝",
    0x33: "POLL 请求数据",
    0x55: "ND 非预期",
    0xFF: "ACK 确认",
}

# 发射端对简单查询的 8 位响应（无报文头、无校验和）
_RESPONSE_PATTERNS = {
    0x00: "NAK 拒绝",
    0x33: "ATN 注意",
    0x55: "ND 未定义",
    0xFF: "ACK 确认",
}

_ADC_REQUESTS = {
    0x00: "结束辅助数据传输",
    0x02: "认证",
    0x05: "复位",
}


# ----------------------------------------------------------------------
# 小工具
# ----------------------------------------------------------------------
def _hex(data: bytes) -> str:
    return " ".join("%02X" % byte for byte in data)


def _signed(byte: int) -> int:
    return byte - 256 if byte > 127 else byte


def _power_level(code: int) -> str:
    if 0 <= code < len(_POWER_LEVELS):
        return _POWER_LEVELS[code]
    return "未知(%d)" % code


def _byte(message: bytes, index: int) -> int:
    return message[index] if index < len(message) else 0


def _pt_name(header: int) -> str:
    if header in _FSK_HEADERS:
        short, name = _FSK_HEADERS[header]
        return "%s %s" % (short, name)
    if header in _FSK_STREAMS:
        short, seq, odd = _FSK_STREAMS[header]
        return "%s 第 %d 包" % (short, seq)
    return "未知报文"


# ----------------------------------------------------------------------
# 各报文字段的中文释义
# ----------------------------------------------------------------------
def _describe_ask(header: int, message: bytes) -> str:
    # BPP 没有专门定义、但 MPP 有定义的报文，按 MPP 解析（例如 0x28 GET）
    if header not in _ASK_HEADERS and header in _MPP_ASK_HEADERS:
        return _describe_mpp(ASK, header, message)

    if header == 0x01:
        return "SIG 信号强度 %d（相对耦合强度 0~255）" % _byte(message, 0)

    if header == 0x02:
        return "EPT 结束功率传输：%s" % _EPT_REASONS.get(
            _byte(message, 0), "保留原因"
        )

    if header == 0x03:
        ce = _signed(_byte(message, 0))
        if ce > 0:
            action = "请求提高功率"
        elif ce < 0:
            action = "请求降低功率"
        else:
            action = "维持当前功率"
        return "CE 控制误差 %+d（%s）" % (ce, action)

    if header == 0x04:
        return "RP8 接收功率计数值 %d（报告值 = 128 × 接收功率 / 参考功率）" % _byte(
            message, 0
        )

    if header == 0x05:
        value = _byte(message, 0)
        if value == 0xFF:
            return "CHS 充电状态：无电池或不可用"
        if value > 100:
            return "CHS 充电状态 %d%%（超出 0~100 范围）" % value
        return "CHS 充电状态 %d%%（%s）" % (
            value, "已充满" if value >= 100 else "充电中",
        )

    if header == 0x06:
        return "PCH 功率控制保持时间 %d ms" % _byte(message, 0)

    if header == 0x07:
        return "GRQ 通用请求：请求发射端发送 %s" % _pt_name(_byte(message, 0))

    if header == 0x09:
        return "NEGO 请求重新协商（重新进入协商阶段）"

    if header == 0x15:
        return "DSR 数据流响应：%s" % _DSR_NAMES.get(
            _byte(message, 0), "保留响应"
        )

    if header == 0x20:
        return "SRQ 特定请求：%s" % _srq_detail(message)

    if header == 0x22:
        kind = _byte(message, 0) & 0x01
        value = _byte(message, 1)
        if kind == 0:
            return "FOD 异物检测：参考品质因数 Q = %d" % value
        return "FOD 异物检测：参考谐振频率 %.2f kHz" % (35.75 + value * 0.5)

    if header == 0x25:
        request = _byte(message, 0)
        if 0x10 <= request <= 0x1F:
            name = "专有辅助数据"
        else:
            name = _ADC_REQUESTS.get(request, "保留请求")
        return "ADC 辅助数据控制：%s（参数 %d）" % (name, _byte(message, 1))

    if header == 0x31:
        mode = _byte(message, 0) & 0x07
        value = _u16be(message, 1)
        modes = {
            0: "正常", 1: "首个校准点", 2: "附加校准点", 4: "正常但抑制响应",
        }
        return "RP 接收功率计数值 %d（模式 %s）" % (
            value, modes.get(mode, "保留模式"),
        )

    if header == 0x51:
        reference = (_byte(message, 0) & 0x3F) * 0.5
        control = _byte(message, 2)
        ai = bool(control & 0x40)
        ob = bool(control & 0x10)
        count = control & 0x07
        window = _byte(message, 3)
        size_ms = (window >> 4) * 4
        offset_ms = (window & 0x0F) * 4
        flags = _byte(message, 4)
        neg = bool(flags & 0x80)
        polarity = bool(flags & 0x40)
        depth = (flags >> 4) & 0x03
        buffer_size = (flags >> 1) & 0x07
        duplicate = bool(flags & 0x01)
        return (
            "CFG 配置：参考功率 %.1f W，功率窗口 %d ms（偏移 %d ms），"
            "传输缓冲 %d B，计数 %d，AI %s，OB %s，FSK %s极性，调制深度 %d，"
            "支持扩展协议 %s，重复 %s"
        ) % (
            reference, size_ms, offset_ms, 1 << (buffer_size + 4), count,
            "开" if ai else "关", "开" if ob else "关",
            "负" if polarity else "正", depth,
            "是" if neg else "否", "是" if duplicate else "否",
        )

    if header in (0x54, 0x55):
        segment = (
            (_byte(message, 0) << 16)
            | (_byte(message, 1) << 8)
            | _byte(message, 2)
        )
        received = _u16be(message, 3)
        expected = crc16_aug_ccitt(message[:3])
        valid = "正确" if received == expected else "错误（应为 0x%04X）" % expected
        return "WPID 无线充电产品标识：段 0x%06X，CRC 0x%04X %s" % (
            segment, received, valid,
        )

    if header == 0x71:
        version = _byte(message, 0)
        manufacturer = _u16be(message, 1)
        ext = bool(_byte(message, 3) & 0x80)
        device = (
            ((_byte(message, 3) & 0x7F) << 24)
            | (_byte(message, 4) << 16)
            | (_byte(message, 5) << 8)
            | _byte(message, 6)
        )
        suffix = "，随后发送扩展标识 XID" if ext else ""
        return "ID 标识：版本 %d.%d，厂商代码 0x%04X，设备标识 0x%08X%s" % (
            version >> 4, version & 0x0F, manufacturer, device, suffix,
        )

    if header == 0x81:
        if _byte(message, 0) == 0xFE:
            return _describe_mpp(ASK, 0x81, message)
        return "XID 扩展标识：%s" % _mpp_xid_detail(message)

    if header in _ASK_STREAMS:
        short, seq, odd = _ASK_STREAMS[header]
        name = "辅助数据" if short == "ADT" else "专有数据"
        return "%s %s 第 %d 包（%s数包，%d 字节）" % (
            short, name, seq, "奇" if odd else "偶", len(message),
        )

    if header in _ASK_HEADERS:
        short, name = _ASK_HEADERS[header]
        return "%s %s" % (short, name)

    return "未知报文（头 0x%02X，%d 字节）" % (header, len(message))


def _describe_fsk(header: int, message: bytes) -> str:
    # BPP 没有专门定义、但 MPP 有定义的报文，按 MPP 解析
    if header not in _FSK_HEADERS and header in _MPP_FSK_HEADERS:
        return _describe_mpp(FSK, header, message)

    if header == 0x00:
        return "NULL 空报文（发射端无数据要发送）"

    if header == 0x30:
        version = _byte(message, 0)
        manufacturer = _u16be(message, 1)
        return "ID 发射端标识：版本 %d.%d，厂商代码 0x%04X" % (
            version >> 4, version & 0x0F, manufacturer,
        )

    if header == 0x31:
        negotiable = _byte(message, 0) & 0x03
        potential = _byte(message, 1) & 0x03
        flags = _byte(message, 2)
        buffer_size = (flags >> 2) & 0x07
        extras = []
        if flags & 0x80:
            extras.append("支持 Dup")
        if flags & 0x40:
            extras.append("支持 AR")
        if flags & 0x20:
            extras.append("支持 OB")
        if flags & 0x02:
            extras.append("支持 WPID")
        if flags & 0x01:
            extras.append("支持 NRS")
        suffix = "，".join(extras) if extras else "无附加能力"
        return "CAP 发射端能力：可协商负载功率 %s，潜在负载功率 %s，传输缓冲 %d B，%s" % (
            _power_level(negotiable), _power_level(potential),
            1 << (buffer_size + 4), suffix,
        )

    if header == 0x32:
        return "XCAP 扩展能力（%d 字节）" % len(message)

    if header == 0x25:
        request = _byte(message, 0)
        if 0x10 <= request <= 0x1F:
            name = "专有辅助数据"
        else:
            name = _ADC_REQUESTS.get(request, "保留请求")
        return "ADC 辅助数据控制：%s（参数 %d）" % (name, _byte(message, 1))

    if header in _FSK_STREAMS:
        short, seq, odd = _FSK_STREAMS[header]
        name = "辅助数据" if short == "ADT" else "专有数据"
        return "%s %s 第 %d 包（%s数包，%d 字节）" % (
            short, name, seq, "奇" if odd else "偶", len(message),
        )

    if header in _FSK_HEADERS:
        short, name = _FSK_HEADERS[header]
        return "%s %s" % (short, name)

    return "未知报文（头 0x%02X，%d 字节）" % (header, len(message))


# ----------------------------------------------------------------------
# MPP（Qi 2.3.1 磁功率协议）头表与释义
# ----------------------------------------------------------------------
PROTOCOL_BPP = "bpp"
PROTOCOL_MPP = "mpp"
PROTOCOL_AUTO = "auto"
PROTOCOL_LABELS = {
    PROTOCOL_AUTO: "自动识别（按报文头，推荐）",
    PROTOCOL_BPP: "BPP/EPP（基础/扩展协议）",
    PROTOCOL_MPP: "MPP（磁功率协议）",
}
DEFAULT_PROTOCOL = PROTOCOL_AUTO
DEFAULT_PROTOCOLS = (PROTOCOL_AUTO, PROTOCOL_BPP, PROTOCOL_MPP)
# 同时被 BPP 定义、但现场几乎都是 MPP 的报文头：无法用长度区分时优先 MPP
_MPP_HINT_HEADERS = frozenset({
    0x0A, 0x13, 0x19, 0x1F, 0x20, 0x23, 0x28, 0x29, 0x2E, 0x58, 0x81, 0x88, 0x96,
})

# MPP PRx→PTx（ASK）头表，规范 MPP Communications Protocol Table 29
_MPP_ASK_HEADERS = {
    0x02: ("EPT", "结束功率传输"),
    0x13: ("MSR", "模式选择请求"),
    0x18: ("CLOAK", "遮盖请求"),
    0x19: ("XCE", "扩展控制误差"),
    0x1A: ("PROP", "专有报文"),
    0x1B: ("PROP", "专有报文"),
    0x20: ("SRQ", "特定请求"),
    0x23: ("CAL_OP", "校准操作"),
    0x26: ("SADT", "同时辅助数据（第 1 包，偶）"),
    0x27: ("SADT", "同时辅助数据（第 1 包，奇）"),
    0x28: ("GET", "获取请求"),
    0x29: ("EDS", "使能数据流"),
    0x2A: ("PROP", "专有报文"),
    0x2B: ("PROP", "专有报文"),
    0x2C: ("CAL_ENTER", "进入校准请求"),
    0x2D: ("CAL_EXIT", "退出校准请求"),
    0x36: ("SADT", "同时辅助数据（第 2 包，偶）"),
    0x37: ("SADT", "同时辅助数据（第 2 包，奇）"),
    0x38: ("SDSR", "同时数据流响应"),
    0x39: ("PROP", "专有报文"),
    0x46: ("SADT", "同时辅助数据（第 3 包，偶）"),
    0x47: ("SADT", "同时辅助数据（第 3 包，奇）"),
    0x48: ("SADC", "同时辅助数据控制"),
    0x49: ("PROP", "专有报文"),
    0x50: ("KEST_COEFF", "K 估计系数"),
    0x56: ("SADT", "同时辅助数据（第 4 包，偶）"),
    0x57: ("SADT", "同时辅助数据（第 4 包，奇）"),
    0x58: ("REPORT", "报告"),
    0x59: ("PROP", "专有报文"),
    0x66: ("SADT", "同时辅助数据（第 5 包，偶）"),
    0x67: ("SADT", "同时辅助数据（第 5 包，奇）"),
    0x76: ("SADT", "同时辅助数据（第 6 包，偶）"),
    0x77: ("SADT", "同时辅助数据（第 6 包，奇）"),
    0x78: ("PLAP", "功率损耗统计参数"),
    0x79: ("PROP", "专有报文"),
    0x81: ("XID", "扩展标识"),
    0x84: ("ECAP", "扩展能力"),
    0x85: ("PROP", "专有报文"),
    0x88: ("PLA_2", "功率损耗统计 2"),
    0x90: ("PLAP_2", "功率损耗统计参数 2"),
    0x96: ("CAL_CAPTURE", "校准采集"),
    0xA8: ("MATEDQ_COEFF", "Mated-Q 系数"),
}

# MPP PTx→PRx（FSK）头表，规范 MPP Communications Protocol 第 9 章
_MPP_FSK_HEADERS = {
    0x01: ("ERR", "错误状态"),
    0x0A: ("EPTR", "结束功率传输请求"),
    0x13: ("MSN", "模式选择通知"),
    0x14: ("CAL_CAPTURE_RSP", "校准采集响应"),
    0x1B: ("CAL_OP_RSP", "校准操作响应"),
    0x1C: ("PROP", "专有报文"),
    0x1D: ("PROP", "专有报文"),
    0x1E: ("CLOAK", "遮盖请求"),
    0x1F: ("CHS", "充电状态"),
    0x23: ("MSS", "模式选择状态"),
    0x26: ("SADT", "同时辅助数据（第 1 包，偶）"),
    0x27: ("SADT", "同时辅助数据（第 1 包，奇）"),
    0x2C: ("PROP", "专有报文"),
    0x2D: ("PROP", "专有报文"),
    0x2E: ("GET", "获取请求"),
    0x2F: ("EDS", "使能数据流"),
    0x34: ("CAL_ENTER_RSP", "进入校准响应"),
    0x36: ("SADT", "同时辅助数据（第 2 包，偶）"),
    0x37: ("SADT", "同时辅助数据（第 2 包，奇）"),
    0x3E: ("PROP", "专有报文"),
    0x3F: ("INV", "逆变器电压"),
    0x40: ("MATEDQ_RES", "Mated-Q 结果"),
    0x43: ("CAL_CAP", "校准能力"),
    0x46: ("SADT", "同时辅助数据（第 3 包，偶）"),
    0x47: ("SADT", "同时辅助数据（第 3 包，奇）"),
    0x4E: ("PROP", "专有报文"),
    0x4F: ("SADC", "同时辅助数据控制"),
    0x54: ("dPCAL_PARAM", "校准参数"),
    0x56: ("SADT", "同时辅助数据（第 4 包，偶）"),
    0x57: ("SADT", "同时辅助数据（第 4 包，奇）"),
    0x5A: ("MODECAP", "功率模式能力"),
    0x5E: ("PROP", "专有报文"),
    0x5F: ("PLAP", "功率损耗统计参数"),
    0x61: ("GMP", "增益测量参数"),
    0x66: ("SADT", "同时辅助数据（第 5 包，偶）"),
    0x67: ("SADT", "同时辅助数据（第 5 包，奇）"),
    0x76: ("SADT", "同时辅助数据（第 6 包，偶）"),
    0x77: ("SADT", "同时辅助数据（第 6 包，奇）"),
    0x88: ("PLAP_2", "功率损耗统计参数 2"),
    0x8E: ("PROP", "专有报文"),
    0x8F: ("XID", "扩展标识"),
    0xA0: ("MODEXCAP", "功率模式扩展能力"),
}

_MPP_SADT_HEADERS = frozenset({
    0x26, 0x27, 0x36, 0x37, 0x46, 0x47, 0x56, 0x57, 0x66, 0x67, 0x76, 0x77,
})

_MPP_SRQ_NAMES = {
    0x00: "结束协商",
    0x05: "重新 Ping 延时",
    0x07: "功率控制保持时间",
    0xA0: "功率损耗统计格式选择",
    0xA1: "控制误差计算方法",
    0xA7: "版本选择",
    0xA9: "控制增益",
    0xF0: "标称功率频率选择",
    0xF3: "扩展功率档位选择",
    0xF5: "Cloak Ping 延时（低字节）",
    0xF6: "功率控制配置",
    0xF7: "Cloak Ping 延时（高字节）",
    0xF8: "Cloak 检测 Ping 间隔",
}

_MPP_SESSION_PREF = {
    0: "无偏好",
    1: "保留功率传输合同",
    2: "不保留功率传输合同",
    3: "保留",
}
_MPP_MAIN_MODES = {
    0: "连续功率模式",
    1: "标称功率模式",
    2: "低功率模式",
    3: "高功率模式",
}
_MPP_MSN_MODES = {
    0: "保留",
    1: "标称功率模式",
    2: "低功率模式",
    3: "高功率模式",
}
_MPP_AUX_MODES = {0: "未选择", 1: "辅助模式（增益测量）"}
_MPP_CLOAK_REASONS = {
    0: "通用",
    1: "强制（拒绝解除遮盖请求）",
    2: "温度受限",
    3: "供电不足",
    4: "共存缓解",
    5: "充电结束",
    6: "PTx 发起",
    7: "异物检测",
}
_MPP_PTX_CLOAK_REASONS = {
    0: "通用",
    2: "温度受限",
    3: "供电不足",
    4: "共存缓解",
    5: "功率模式切换",
}
_MPP_RCS_STATUS = {
    0: "正常运行",
    1: "已到达分配的最大功率",
    2: "系统保护已启用",
    3: "已到达支持的最高电压",
    4: "已到达支持的最低电压",
}
_MPP_MSS_STATUS = {0: "成功", 1: "处理中", 2: "失败", 3: "忙"}
_MPP_MSS_ERRORS = {
    0: "无错误",
    1: "不支持所请求的模式",
    2: "模式切换失败",
    3: "无法满足会话偏好",
}
_MPP_ERRORS = {0: "无错误", 1: "无法计算"}
_MPP_ERR_INFO = {
    0: "数字 Ping 电平（128kHz_HB_High）导致无法计算",
    1: "缺少 128_HPM 数字 Ping 的生态缩放系数",
    2: "测量误差导致无法计算",
    3: "保留",
}
_MPP_EPTR_REASONS = {0: "功率模式切换"}
_MPP_GET_PARAMS = {
    0: "扩展标识（XID）",
    2: "逆变器电压",
    3: "功率损耗统计参数（PLAP）",
    4: "扩展能力（ECAP）",
    5: "调节控制状态",
    6: "充电状态",
    7: "估计耦合系数 K",
    9: "错误状态",
    10: "功率模式能力",
    11: "功率模式扩展能力",
    12: "Mated-Q 结果",
    13: "PLA_2 参数",
    15: "增益测量参数",
    16: "校准能力",
    17: "DPLOSS 校准参数",
}
_MPP_GET_TARGETS = {
    1: "功率损耗统计参数（PLAP）",
    2: "PRx 标识报告",
    3: "充电状态",
    4: "使能数据流",
}
_MPP_POWER_LIMIT_REASONS = {
    0: "无限制",
    2: "检测到异物",
    3: "欠压保护",
    4: "过温",
    5: "达到最高逆变器电压",
    6: "过流",
    7: "达到最大可用功率",
    8: "当前功率模式限制",
    10: "未满足校准要求",
}
_MPP_PLA_FORMATS = {0: "PLA 基线格式", 1: "保留", 2: "PLA_2 格式", 3: "保留"}
_MPP_XCE_METHODS = {0: "非补偿（默认）", 1: "保留", 2: "增益线性化", 3: "保留"}
_MPP_SDSR_TYPES = {0: "已接受", 1: "非预期数据", 2: "忙", 3: "CRC 错误"}
_MPP_SADC_REQUESTS = {
    0: "复位所有数据流",
    1: "复位指定数据流",
    2: "关闭并中止数据流",
    3: "关闭并完成数据流",
    4: "开启数据流",
    5: "保留",
    6: "保留",
    7: "保留",
}
_MPP_SADC_PARAMS = {2: "参数 0", 3: "整个数据流负载的 CRC-16", 4: "传输长度（字节）"}
_MPP_CAL_CAP_STATUS = {
    0: "无校准数据",
    1: "校准进行中",
    2: "正在处理校准点",
    3: "校准成功，部分功率限制已解除",
    4: "校准成功，全部功率限制已解除",
    5: "校准完成但未满足要求",
    6: "校准被中止",
    7: "保留",
}
_MPP_CAL_CAPTURE_STATUS = {
    0: "已记录",
    1: "校准未激活",
    2: "缺少关键数据",
    3: "功率过高",
    4: "索引越界",
    5: "检测到异物",
    6: "忙",
    7: "测量置信度低",
}
_MPP_CAL_ENTER_REASONS = {
    0: "无错误",
    1: "未选择 PLA 格式 2",
    2: "需要先刷新 FOD",
    3: "检测到异物",
    4: "未处于功率传输阶段",
    5: "忙",
    6: "不支持所请求的校准模式",
    7: "保留",
}
_MPP_CAL_OP_STATUS = {
    0: "已接受",
    1: "校准未激活",
    2: "模式验证失败",
    3: "忙",
    4: "处理中",
    5: "保留",
}
_MPP_CAL_OP_NAMES = {0: "初始化", 1: "提交", 2: "保留", 3: "保留"}
_MPP_CAL_CAPTURE_OPS = {
    0: "保留",
    1: "清除指定索引的校准点",
    2: "采集指定索引的功率参数",
    3: "保留",
}
_MPP_MATEDQ_STATUS = {
    0: "无法计算（缺少系数）",
    1: "无异物",
    2: "检测到异物",
    3: "无法确定",
}


def _u16be(message: bytes, index: int) -> int:
    return (_byte(message, index) << 8) | _byte(message, index + 1)


def _s16be(message: bytes, index: int) -> int:
    value = _u16be(message, index)
    return value - 0x10000 if value & 0x8000 else value


def _mpp_stream_name(bit: int) -> str:
    if bit == 1:
        return "Qi 认证"
    if bit == 2:
        return "主动冷却"
    if 8 <= bit <= 15:
        return "专有流 %d" % bit
    return "保留流 %d" % bit


def _mpp_streams_text(mask: int) -> str:
    names = [_mpp_stream_name(bit) for bit in range(16) if mask & (1 << bit)]
    return "、".join(names) if names else "无"


def _srq_name(request: int) -> str:
    if request in _MPP_SRQ_NAMES:
        return _MPP_SRQ_NAMES[request]
    if request in _SRQ_NAMES:
        return _SRQ_NAMES[request]
    if request in (0xF1, 0xF2, 0xF4, 0xF9, 0xFA, 0xFB, 0xFC):
        return "保留请求"
    if 0xE0 <= request <= 0xEF:
        return "MPP 专有请求"
    if 0xF0 <= request <= 0xFF:
        return "专有请求"
    return "保留请求"


def _srq_param_text(request: int, parameter: int) -> str:
    if request == 0x00:
        return "更改了 %d 个功率传输合同元素" % parameter
    if request == 0x01:
        return "%.1f W" % ((parameter & 0x3F) * 0.5)
    if request == 0x02:
        if parameter == 0x31:
            return "改用 16 位分辨率"
        return "参数不符合规定"
    if request == 0x03:
        cycles = {0: 512, 1: 256, 2: 128, 3: 64}.get(
            (parameter >> 3) & 0x03, 512
        )
        polarity = "负" if parameter & 0x04 else "正"
        depth = parameter & 0x03
        return "极性：%s，调制深度：%d，每比特 %d 个周期" % (
            polarity, depth, cycles,
        )
    if request == 0x04:
        return "%.1f W" % ((parameter & 0x3F) * 0.5)
    if request == 0x05:
        return "%.1f s" % ((parameter & 0x3F) * 0.2)
    if request == 0x06:
        return "确认是否支持"
    if request == 0x07:
        return "%d ms" % parameter
    if request == 0xA0:
        return _MPP_PLA_FORMATS.get(parameter & 0x03, "保留格式")
    if request == 0xA1:
        return _MPP_XCE_METHODS.get(parameter & 0x03, "保留方法")
    if request == 0xA7:
        return "协议版本 %d.%d" % (
            (parameter >> 4) & 0x0F, parameter & 0x0F,
        )
    if request == 0xA9:
        return "参数 %d" % parameter
    if request == 0xF0:
        if parameter == 1:
            return "360kHz"
        return "保留值"
    if request == 0xF3:
        return "%.1f W" % (parameter * 0.1)
    if request == 0xF5:
        return "%d（单位 100 ms）" % parameter
    if request == 0xF6:
        return "启用低 K 功率配置" if parameter & 0x01 else "不使用低 K 功率配置"
    if request == 0xF7:
        return "%d（单位 100 ms）" % parameter
    if request == 0xF8:
        if parameter == 0:
            return "禁用"
        return "%d ms" % (parameter * 100)
    if 0xE0 <= request <= 0xEF:
        return "自定义参数 %d" % parameter
    return ""


def _srq_detail(message: bytes) -> str:
    request = _byte(message, 0)
    parameter = _byte(message, 1)
    name = _srq_name(request)
    param_text = _srq_param_text(request, parameter)
    if param_text:
        return "%s：%s" % (name, param_text)
    return name


def _mpp_xid_detail(message: bytes) -> str:
    if _byte(message, 0) != 0xFE:
        value = 0
        for byte in message[:8]:
            value = (value << 8) | byte
        return "扩展设备标识 0x%016X" % value
    restricted = bool(_byte(message, 1) & 0x80)
    measured = (
        ((_byte(message, 2) & 0x0F) << 8) | _byte(message, 3)
    ) * 20
    a0r = _signed(_byte(message, 4)) / 100.0
    a1r = _signed(_byte(message, 5)) / 100.0
    threshold = _byte(message, 6)
    parts = [
        "受限模式" if restricted else "全功能模式",
        "测量电压 %.2f V" % (measured / 1000.0),
        "生态缩放系数 a0r=%.2f、a1r=%.2f" % (a0r, a1r),
        "阈值 %d" % threshold,
    ]
    if threshold != 100:
        parts.append("规范要求阈值 100")
    return "，".join(parts)


def _mpp_ptx_xid_detail(message: bytes) -> str:
    b0 = _byte(message, 0)
    app = bool(b0 & 0x02)
    uid = bool(b0 & 0x01)
    device = (
        ((_byte(message, 4) & 0x7F) << 13)
        | (_byte(message, 5) << 5)
        | (_byte(message, 6) >> 3)
    )
    parts = ["设备标识 0x%05X" % device]
    if app:
        parts.append("支持主动对准")
    if uid:
        parts.append("唯一标识")
    return "，".join(parts)


def _mpp_ecap_fsk_detail(message: bytes) -> str:
    potential = _byte(message, 2) * 0.1
    negotiable = _byte(message, 4) * 0.1
    b5 = _byte(message, 5)
    b6 = _byte(message, 6)
    cal = bool(b5 & 0x40)
    reason = _MPP_POWER_LIMIT_REASONS.get(b5 & 0x0F, "保留原因")
    src = bool(b6 & 0x80)
    buffer_size = (b6 >> 3) & 0x07
    concurrent = b6 & 0x07
    return (
        "潜在负载功率 %.1f W，可协商负载功率 %.1f W，校准支持 %s，"
        "功率限制原因 %s，受限电源 %s，接收缓冲 %d B，并发数据流 %d"
    ) % (
        potential, negotiable, "是" if cal else "否", reason,
        "是" if src else "否", 16 << buffer_size, concurrent,
    )


def _mpp_mode_capability_detail(message: bytes) -> str:
    b0 = _byte(message, 0)
    b1 = _byte(message, 1)
    b2 = _byte(message, 2)
    active_main = _MPP_MAIN_MODES.get((b0 >> 3) & 0x03, "保留模式")
    active_aux = "启用" if b0 & 0x01 else "未启用"
    mains = []
    if b1 & 0x01:
        mains.append("连续")
    if b1 & 0x10:
        mains.append("标称")
    if b2 & 0x01:
        mains.append("低")
    if b2 & 0x10:
        mains.append("高")
    auxes = []
    if b1 & 0x02:
        auxes.append("连续")
    if b1 & 0x20:
        auxes.append("标称")
    if b2 & 0x20:
        auxes.append("高")
    return "当前 %s（辅助模式%s）；支持主模式 %s；支持辅助模式 %s" % (
        active_main,
        active_aux,
        "、".join(mains) if mains else "无",
        "、".join(auxes) if auxes else "无",
    )


def _mpp_modes_extended_detail(message: bytes) -> str:
    cpm = "电压 %.1f~%.1f V、负载功率 %.1f W" % (
        _byte(message, 0) * 0.1, _byte(message, 1) * 0.1, _byte(message, 2) * 0.1,
    )
    lpm = "电压 %.1f~%.1f V、负载功率 %.1f W" % (
        _byte(message, 3) * 0.1, _byte(message, 4) * 0.1, _byte(message, 5) * 0.1,
    )
    npm = "电压 %.1f~%.1f V、负载功率 %.1f W" % (
        _byte(message, 6) * 0.1, _byte(message, 7) * 0.1, _byte(message, 8) * 0.1,
    )
    hpm = "电压 %.1f~%.1f V、负载功率 %.1f W" % (
        _byte(message, 9) * 0.1, _byte(message, 10) * 0.1, _byte(message, 11) * 0.1,
    )
    return "连续 %s；低功率 %s；标称 %s；高功率 %s" % (cpm, lpm, npm, hpm)


def _mpp_detail(direction: str, header: int, message: bytes) -> str:
    b0 = _byte(message, 0)
    if direction == ASK:
        if header == 0x02:
            return _EPT_REASONS.get(b0, "保留原因")
        if header == 0x13:
            pref = _MPP_SESSION_PREF.get((b0 >> 6) & 0x03, "保留")
            main = _MPP_MAIN_MODES.get((b0 >> 3) & 0x03, "保留模式")
            aux = _MPP_AUX_MODES.get(b0 & 0x01, "保留")
            return "请求切换到 %s（会话偏好：%s；辅助模式：%s）" % (
                main, pref, aux,
            )
        if header == 0x18:
            return _MPP_CLOAK_REASONS.get(b0 & 0x0F, "保留原因")
        if header == 0x19:
            value = _signed(b0)
            if value > 0:
                action = "请求提高功率"
            elif value < 0:
                action = "请求降低功率"
            else:
                action = "维持当前功率"
            return "控制误差 %+d（%s）" % (value, action)
        if header == 0x20:
            return _srq_detail(message)
        if header == 0x23:
            operation = (b0 >> 1) & 0x03
            return _MPP_CAL_OP_NAMES.get(operation, "保留")
        if header == 0x28:
            parameter = _byte(message, 1)
            target = _MPP_GET_PARAMS.get(parameter)
            if target is None:
                return "请求保留的 PTx 数据（参数 %d）" % parameter
            return "请求 PTx 返回 %s" % target
        if header == 0x29:
            return _mpp_streams_text(_u16be(message, 0))
        if header == 0x2C:
            resume = bool(b0 & 0x01)
            return (
                "保留校准点和已提交数据"
                if resume
                else "清除校准点但保留已提交数据"
            )
        if header == 0x2D:
            clear = bool(b0 & 0x01)
            return (
                "清除校准点和已提交数据"
                if clear
                else "保留校准点和已提交数据"
            )
        if header == 0x38:
            return "数据流 %d，%s" % (
                _byte(message, 1) & 0x0F,
                _MPP_SDSR_TYPES.get(_byte(message, 2) & 0x03, "保留类型"),
            )
        if header == 0x48:
            request = b0 & 0x07
            stream = _byte(message, 1) & 0x0F
            request_text = _MPP_SADC_REQUESTS.get(request, "保留请求")
            if request == 0:
                return request_text
            return "%s（数据流 %d）" % (request_text, stream)
        if header == 0x50:
            selector = b0 & 0x0F
            if selector != 0:
                return "KEST 系数选择保留"
            return "128_HPM 系数 1=%.2f、系数 2=%.2f" % (
                _signed(_byte(message, 1)) / 100.0,
                _signed(_byte(message, 2)) / 100.0,
            )
        if header == 0x58:
            selector = (b0 >> 5) & 0x07
            if selector == 1:
                return "估计接收功率 %.1f W，整流功率 %.1f W" % (
                    _u16be(message, 1) / 1000.0,
                    _u16be(message, 3) / 1000.0,
                )
            if selector == 0:
                return "PRx 标识报告：设备标识 0x%06X" % (
                    (_byte(message, 2) << 16)
                    | (_byte(message, 3) << 8)
                    | _byte(message, 4)
                )
            return "保留报文"
        if header == 0x78:
            return "常数 %d、%d、%d" % (
                _s16be(message, 1),
                _s16be(message, 3),
                _s16be(message, 5),
            )
        if header == 0x81:
            return _mpp_xid_detail(message)
        if header == 0x84:
            min_power = (_byte(message, 3) & 0x3F) * 0.5
            streams = (_byte(message, 5) >> 5) & 0x07
            buffer_size = (_byte(message, 5) >> 2) & 0x07
            return "最低充电功率 %.1f W，并发数据流 %d，接收缓冲 %d B" % (
                min_power, streams, 16 << buffer_size,
            )
        if header == 0x88:
            return (
                "估计接收功率 %.1f W，整流功率 %.1f W，"
                "整流电压 %.2f V，整流电流 %d mA"
            ) % (
                _u16be(message, 1) / 1000.0,
                _u16be(message, 3) / 1000.0,
                _u16be(message, 5) / 1000.0,
                _u16be(message, 7),
            )
        if header == 0x90:
            return "固定系数 %d，ITX=%d，IRECT=%d，VRECT=%d" % (
                _u16be(message, 1),
                _s16be(message, 3),
                _s16be(message, 5),
                _s16be(message, 8),
            )
        if header == 0x96:
            return (
                "校准点 %d，操作 %s，估计接收功率 %.1f W，整流功率 %.1f W，"
                "整流电压 %.2f V，整流电流 %d mA"
            ) % (
                b0 & 0x3F,
                _MPP_CAL_CAPTURE_OPS.get(_byte(message, 1) & 0x03, "保留"),
                _u16be(message, 2) / 1000.0,
                _u16be(message, 4) / 1000.0,
                _u16be(message, 6) / 1000.0,
                _u16be(message, 8),
            )
        if header == 0xA8:
            return "g0=%.3f，g1=%.3f，d0=%.3f" % (
                _s16be(message, 1) * 0.001,
                _s16be(message, 3) * 0.001,
                _s16be(message, 5) * 0.001,
            )
        if header in _MPP_SADT_HEADERS:
            return "数据流 %d，负载 %d 字节" % (
                b0 & 0x0F, max(len(message) - 1, 0),
            )
        return ""

    if header == 0x01:
        error = _MPP_ERRORS.get(b0 & 0x03, "保留错误")
        if (b0 & 0x03) == 0:
            return "无错误"
        info = _MPP_ERR_INFO.get((b0 >> 5) & 0x07, "保留信息")
        return "%s：%s" % (error, info)
    if header == 0x0A:
        return _MPP_EPTR_REASONS.get(
            b0 & 0x0F, "保留原因"
        )
    if header == 0x13:
        return "建议切换到 %s" % _MPP_MSN_MODES.get(
            (b0 >> 3) & 0x03, "保留模式"
        )
    if header == 0x14:
        return _MPP_CAL_CAPTURE_STATUS.get(
            b0 & 0x07, "保留状态"
        )
    if header == 0x1B:
        return _MPP_CAL_OP_STATUS.get(
            b0 & 0x07, "保留状态"
        )
    if header == 0x1E:
        selector = (b0 >> 4) & 0x0F
        if selector == 0:
            return _MPP_PTX_CLOAK_REASONS.get(
                b0 & 0x0F, "保留原因"
            )
        if selector == 3:
            return _MPP_RCS_STATUS.get(
                b0 & 0x0F, "保留状态"
            )
        return "保留报文"
    if header == 0x1F:
        if b0 == 0xFE:
            return "电池电量暂不可用"
        if b0 == 0xFF:
            return "设备无电池"
        if b0 <= 100:
            return "电池电量 %d%%" % b0
        return "保留值"
    if header == 0x23:
        return "状态：%s，错误：%s" % (
            _MPP_MSS_STATUS.get(b0 & 0x03, "保留状态"),
            _MPP_MSS_ERRORS.get(_byte(message, 1) & 0x03, "保留错误"),
        )
    if header == 0x2E:
        parameter = _byte(message, 1)
        target = _MPP_GET_TARGETS.get(parameter)
        if target is None:
            return "请求保留的 PRx 数据（参数 %d）" % parameter
        return "请求 PRx 发送 %s" % target
    if header == 0x2F:
        return _mpp_streams_text(_u16be(message, 0))
    if header == 0x34:
        response = b0 & 0x01
        reason = (b0 >> 4) & 0x07
        if response:
            return "接受：最多 %d 个校准点，最长 %d 分钟" % (
                _byte(message, 1), _byte(message, 2),
            )
        return "拒绝：%s" % _MPP_CAL_ENTER_REASONS.get(
            reason, "保留原因"
        )
    if header == 0x3F:
        selector = b0
        if selector == 0:
            vinv = (
                ((_byte(message, 1) & 0x3F) << 8) | _byte(message, 2)
            ) * 2
            return "%.3f V" % (vinv / 1000.0)
        if selector == 1:
            return "数据流 %d，%s" % (
                _byte(message, 1) & 0x0F,
                _MPP_SDSR_TYPES.get(_byte(message, 2) & 0x03, "保留类型"),
            )
        if selector == 2:
            value = ((_byte(message, 1) & 0x0F) << 8) | _byte(message, 2)
            return "K = %.3f" % (value / 4095.0)
        return "保留报文"
    if header == 0x40:
        return _MPP_MATEDQ_STATUS.get(b0 & 0x03, "保留状态")
    if header == 0x43:
        return "%s，校准模式 0 %s" % (
            _MPP_CAL_CAP_STATUS.get(b0 & 0x07, "保留状态"),
            "支持" if _byte(message, 1) & 0x01 else "不支持",
        )
    if header == 0x4F:
        request = b0 & 0x07
        if request == 0:
            return _MPP_SADC_REQUESTS.get(request, "保留请求")
        return "%s（数据流 %d）" % (
            _MPP_SADC_REQUESTS.get(request, "保留请求"),
            _byte(message, 1) & 0x0F,
        )
    if header == 0x54:
        if b0 & 0x01:
            return "无效"
        return "Alpha=%d，Beta=%d" % (
            _u16be(message, 1), _u16be(message, 3),
        )
    if header == 0x5A:
        return _mpp_mode_capability_detail(message)
    if header == 0x5F:
        return "常数 %d、%d" % (
            _s16be(message, 1), _s16be(message, 3),
        )
    if header == 0x61:
        return "标称 %.3f，高功率 %.3f，连续 %.3f" % (
            _s16be(message, 0) / 1000.0,
            _s16be(message, 2) / 1000.0,
            _s16be(message, 4) / 1000.0,
        )
    if header == 0x88:
        return "PLA_2 系数 %d" % _u16be(message, 1)
    if header == 0x8F:
        selector = (b0 >> 4) & 0x0F
        if selector == 0:
            return _mpp_ptx_xid_detail(message)
        if selector == 1:
            return _mpp_ecap_fsk_detail(message)
        return "保留报文"
    if header == 0xA0:
        return _mpp_modes_extended_detail(message)
    if header in _MPP_SADT_HEADERS:
        return "数据流 %d，负载 %d 字节" % (
            b0 & 0x0F, max(len(message) - 1, 0),
        )
    return ""


def _describe_mpp(direction: str, header: int, message: bytes) -> str:
    """MPP 协议中文释义（表随方向不同而不同）。"""
    side = "ASK" if direction == ASK else "FSK"
    if direction == ASK:
        entry = _MPP_ASK_HEADERS.get(header)
        if header == 0x58 and ((_byte(message, 0) >> 5) & 0x07) == 1:
            entry = ("PLA", "功率损耗统计")
    else:
        entry = _MPP_FSK_HEADERS.get(header)
        selector = _byte(message, 0)
        if header == 0x1E:
            nibble = (selector >> 4) & 0x0F
            entry = {
                0: ("CLOAK", "遮盖请求"),
                3: ("RCS", "调节控制状态"),
            }.get(nibble)
        elif header == 0x8F:
            nibble = (selector >> 4) & 0x0F
            entry = {
                0: ("XID", "扩展标识"),
                1: ("ECAP", "扩展能力"),
            }.get(nibble)
        elif header == 0x3F:
            entry = {
                0: ("INV", "逆变器电压"),
                1: ("SDSR", "同时数据流响应"),
                2: ("KEST", "估计耦合系数"),
            }.get(selector)
    if not entry:
        return "未知报文（MPP/%s，头 0x%02X，%d 字节）" % (
            side, header, len(message),
        )
    short, name = entry
    detail = _mpp_detail(direction, header, message)
    if detail:
        return "%s %s：%s" % (short, name, detail)
    return "%s %s" % (short, name)


def _header_known(direction: str, header: int, protocol: str) -> bool:
    if protocol == PROTOCOL_MPP:
        table = _MPP_ASK_HEADERS if direction == ASK else _MPP_FSK_HEADERS
    else:
        table = _ASK_HEADERS if direction == ASK else _FSK_HEADERS
    return header in table


def _expected_body(direction: str, header: int, protocol: str) -> int:
    if protocol == PROTOCOL_BPP and direction == FSK and header == 0x00:
        return 2
    return message_size(header) + 1


def _direction_score(direction: str, data: bytes) -> int:
    header = data[0]
    available = len(data)
    if direction == FSK and available == 1 and header in _RESPONSE_PATTERNS:
        return 8
    best = 0
    for protocol in (PROTOCOL_MPP, PROTOCOL_BPP):
        if not _header_known(direction, header, protocol):
            continue
        exact = available == _expected_body(direction, header, protocol)
        best = max(best, 4 if exact else 2)
    return best


def guess_direction(data: bytes) -> str:
    """抓包行只有字节、没有方向标识时，按报文头判断 ASK/FSK。"""
    if not data:
        return ASK
    ask = _direction_score(ASK, data)
    fsk = _direction_score(FSK, data)
    return ASK if ask >= fsk else FSK


def select_protocol(
    direction: str, header: int, message_length: int, protocol: str,
) -> str:
    """protocol 为 auto 时，按报文头和长度挑选 BPP/MPP。"""
    if protocol in (PROTOCOL_BPP, PROTOCOL_MPP):
        return protocol
    candidates = [
        p for p in (PROTOCOL_MPP, PROTOCOL_BPP)
        if _header_known(direction, header, p)
    ]
    if not candidates:
        return PROTOCOL_BPP
    exact = [
        p for p in candidates
        if message_length + 1 == _expected_body(direction, header, p)
    ]
    if len(exact) == 1:
        return exact[0]
    if exact:
        candidates = exact
    if len(candidates) == 1:
        return candidates[0]
    return PROTOCOL_MPP if header in _MPP_HINT_HEADERS else PROTOCOL_BPP


def describe(
    direction: str,
    header: int,
    message: bytes,
    protocol: str = DEFAULT_PROTOCOL,
) -> str:
    """返回一句中文报文含义（不含方向前缀与校验结果）。"""
    if protocol not in (PROTOCOL_BPP, PROTOCOL_MPP):
        protocol = select_protocol(direction, header, len(message), protocol)
    if protocol == PROTOCOL_MPP:
        return _describe_mpp(direction, header, message)
    if direction == FSK:
        return _describe_fsk(header, message)
    return _describe_ask(header, message)


# ----------------------------------------------------------------------
# 字节流 -> 注释行
# ----------------------------------------------------------------------
def annotate(
    data: bytes,
    direction: Optional[str] = None,
    protocol: str = DEFAULT_PROTOCOL,
    max_packets: Optional[int] = None,
) -> List[str]:
    """把一段字节按报文切分，返回中文注释行列表。

    * ``direction`` 为 None 时按报文头自动判断 ASK/FSK（手机端抓包常见）；
    * ``protocol`` 为 auto 时逐条报文判断 BPP/MPP（MPP 常见头优先 MPP）；
    * 兼容完整报文（含校验和）、省略校验和的抓包、长度不足的末尾报文；
    * ``max_packets`` 限制最多解析几条，避免“忽略首字节”后把剩余字节
      误当成下一条报文而输出两份结果。
    """
    lines: List[str] = []
    index = 0
    total = len(data)
    while index < total:
        if max_packets is not None and len(lines) >= max_packets:
            break
        available = total - index
        header = data[index]
        current = direction or guess_direction(data[index:])
        label = DIRECTION_LABELS.get(current, "QI")
        # 单字节响应模式只由发射端（FSK）发出，不属于数据报文
        if (
            current == FSK
            and available == 1
            and header in _RESPONSE_PATTERNS
        ):
            lines.append(
                "%s 响应模式 %s"
                % (label, _RESPONSE_PATTERNS[header])
            )
            index += 1
            continue
        size = 0 if (current == FSK and header == 0x00) else message_size(header)
        body_length = size + 1
        if available < body_length:
            # 抓包可能被截断：按已有字节尽量解析，并标注缺少多少
            message = data[index + 1:total]
            proto = select_protocol(current, header, len(message), protocol)
            body = describe(current, header, message, proto)
            lines.append(
                "%s %s · 数据不完整（收到 %d/%d 字节）"
                % (label, body, available, body_length)
            )
            break
        message = data[index + 1:index + 1 + size]
        proto = select_protocol(current, header, len(message), protocol)
        body = describe(current, header, message, proto)
        expected = compute_checksum(data[index:index + body_length])
        with_checksum = False
        if available == body_length + 1:
            # 长度刚好多一个字节：这一字节只能是校验和
            received = data[index + body_length]
            if received == expected:
                with_checksum = True
            else:
                lines.append(
                    "%s %s · 校验和错误：收到 0x%02X，应为 0x%02X"
                    % (label, body, received, expected)
                )
                index += body_length + 1
                continue
        elif available > body_length + 1:
            # 后面还有别的报文：校验和对得上才认为带校验和，
            # 否则按“省略校验和”的抓包日志继续解析下一条。
            with_checksum = data[index + body_length] == expected
        if with_checksum:
            lines.append(
                "%s %s · 校验和 0x%02X 正确" % (label, body, expected)
            )
            index += body_length + 1
        else:
            lines.append("%s %s" % (label, body))
            index += body_length
    return lines


# ----------------------------------------------------------------------
# 日志行 -> 方向 + 字节
# ----------------------------------------------------------------------
_TIMESTAMP_RE = re.compile(
    r"^\s*(?:\[\d{1,2}:\d{2}:\d{2}(?:[.,]\d{1,3})?\]"
    r"|\d{1,2}:\d{2}:\d{2}(?:[.,]\d{1,3})?)\s*"
)
_TOKEN_SPLIT_RE = re.compile(r"[\s,;:|=]+")
_HEX_BYTE_RE = re.compile(r"^[0-9A-Fa-f]{2}$")
_HEX_RUN_RE = re.compile(r"^[0-9A-Fa-f]{4,}$")
_CHANNEL_PREFIX_RE = re.compile(
    r"^\s*(?:(?:ch|channel)\s*[:：]\s*[0-9A-Fa-f]{1,4}(?![0-9A-Fa-f])"
    r"|id\s*[:：])\s*",
    re.IGNORECASE,
)
_CH_PREFIX_RE = re.compile(
    r"^\s*(?:\[\d+\]\s*)?(?:ch|channel)\s*[:：]\s*", re.IGNORECASE
)
_ID_PREFIX_RE = re.compile(
    r"^\s*(?:\[\d+\]\s*)?id\s*[:：]\s*", re.IGNORECASE
)


def strip_timestamp(line: str) -> str:
    return _TIMESTAMP_RE.sub("", line, count=1)


def line_has_tag(line: str, tag: str) -> bool:
    """判断行内是否出现指定的关键字（忽略大小写、要求词边界）。"""
    tag = (tag or "").strip()
    if not tag:
        return False
    pattern = r"(?<![0-9A-Za-z_])" + re.escape(tag) + r"(?![0-9A-Za-z_])"
    return re.search(pattern, line, re.IGNORECASE) is not None


def is_channel_line(line: str) -> bool:
    """是否是手机抓包的 ``ch:003e`` / ``id:`` 前缀行。"""
    return _CHANNEL_PREFIX_RE.match(strip_timestamp(line)) is not None


def parse_hex(text: str) -> bytes:
    """取行内第一段连续的十六进制字节，遇到非十六进制 token 即停止。

    支持 ``03 0A``、``03,0A``、``0x03 0x0A``、``03100A`` 等写法。
    """
    out = bytearray()
    for token in _TOKEN_SPLIT_RE.split(text):
        if not token:
            continue
        value = token
        if value[:2].lower() == "0x":
            value = value[2:]
        if _HEX_BYTE_RE.match(value):
            out.append(int(value, 16))
        elif _HEX_RUN_RE.match(value) and len(value) % 2 == 0:
            out.extend(bytes.fromhex(value))
        else:
            break
    return bytes(out)


def _find_direction(line: str, ask_tag: str, fsk_tag: str) -> Tuple[Optional[str], int]:
    for direction, tag in ((ASK, ask_tag), (FSK, fsk_tag)):
        tag = (tag or "").strip()
        if not tag:
            continue
        pattern = r"(?<![0-9A-Za-z_])" + re.escape(tag) + r"(?![0-9A-Za-z_])"
        match = re.search(pattern, line, re.IGNORECASE)
        if match:
            return direction, match.end()
    return None, -1


_FIRST_NUMBER_RE = re.compile(r"^[\s:：,，;；=]*?(?:0[xX])?([0-9A-Fa-f]+)")


def _skip_first_number(rest: str) -> Tuple[str, int]:
    """去掉文本开头的第一个十六进制数（``07``、``003f``、``0x03``）。

    返回 (剩余文本, 跳过的十六进制位数)；开头没有数字时原样返回。
    """
    match = _FIRST_NUMBER_RE.match(rest)
    if not match:
        return rest, 0
    return rest[match.end():], len(match.group(1))


@dataclass
class LineAnalysis:
    direction: Optional[str] = None
    data: bytes = b""
    notes: List[str] = field(default_factory=list)
    pending: Optional[str] = None
    ignored_first: int = 0  # 被忽略的数字折算成的字节数（提示用）


def analyze_line(
    line: str,
    ask_tag: str = DEFAULT_ASK_TAG,
    fsk_tag: str = DEFAULT_FSK_TAG,
    pending_dir: Optional[str] = None,
    ignore_first_byte: bool = False,
) -> LineAnalysis:
    """识别一行日志的方向并提取字节。

    * 行首时间戳（如 ``14:30:08.94``）先去掉；
    * 行内出现配置的标识符 → 用该方向解析其后的十六进制字节；
    * 手机端抓包 ``ch:0030`` / ``id:`` 前缀 → 去掉前缀，方向自动判断；
    * ``ignore_first_byte`` 为真时，丢弃关键字后的第一个十六进制数，
      例如 ``Rx: 07 05 55`` 丢 ``07``，``ch:003f 71…`` 丢整段 ``003f``；
    * 只有标识符、没有数据 → 记下方向，供后续只有十六进制的行使用。
    """
    line = strip_timestamp(line)

    # 手机端抓包：``ch:003f`` 的 003f 是通道号，不属于报文；``id:`` 只是标记。
    ch_prefix = _CH_PREFIX_RE.match(line)
    if ch_prefix:
        rest, digits = _skip_first_number(line[ch_prefix.end():])
        raw = parse_hex(rest)
        if raw:
            return LineAnalysis(
                direction=None, data=raw,
                ignored_first=(digits + 1) // 2 if digits else 0,
            )
    id_prefix = _ID_PREFIX_RE.match(line)
    if id_prefix:
        raw = parse_hex(line[id_prefix.end():])
        if raw:
            return LineAnalysis(direction=None, data=raw)

    direction, position = _find_direction(line, ask_tag, fsk_tag)
    if direction is not None:
        rest = line[position:]
        ignored = 0
        if ignore_first_byte:
            rest, digits = _skip_first_number(rest)
            ignored = (digits + 1) // 2
        raw = parse_hex(rest)
        pending = direction if not raw else None
        return LineAnalysis(
            direction=direction, data=raw, pending=pending, ignored_first=ignored,
        )

    channel = _CHANNEL_PREFIX_RE.match(line)
    if channel:
        raw = parse_hex(line[channel.end():])
        if raw:
            # 方向留空，交给 annotate 按报文头自动判断
            return LineAnalysis(direction=None, data=raw)

    if pending_dir:
        raw = parse_hex(line)
        if raw:
            return LineAnalysis(direction=pending_dir, data=raw)
    return LineAnalysis()


def annotate_line(
    line: str,
    ask_tag: str = DEFAULT_ASK_TAG,
    fsk_tag: str = DEFAULT_FSK_TAG,
    pending_dir: Optional[str] = None,
    ignore_first_byte: bool = False,
    protocol: str = DEFAULT_PROTOCOL,
) -> LineAnalysis:
    """analyze_line + 生成注释行的便捷入口。"""
    result = analyze_line(
        line, ask_tag, fsk_tag, pending_dir, ignore_first_byte,
    )
    if result.data:
        limit = 1 if result.ignored_first else None
        result.notes = annotate(
            result.data, result.direction, protocol, max_packets=limit,
        )
    return result
