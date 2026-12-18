# -*- coding: utf-8 -*-
"""QI 协议解析测试：python -m unittest discover -s tests -v"""

import os
import sys
import io
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import qi_protocol  # noqa: E402


class QiPacketTests(unittest.TestCase):
    """报文长度、校验和与字段中文含义（BPP/EPP）。"""

    @staticmethod
    def packet(header, message=b""):
        body = bytes([header]) + bytes(message)
        return body + bytes([qi_protocol.compute_checksum(body)])

    def test_message_size_boundaries(self):
        self.assertEqual(qi_protocol.message_size(0x00), 1)
        self.assertEqual(qi_protocol.message_size(0x1F), 1)
        self.assertEqual(qi_protocol.message_size(0x20), 2)
        self.assertEqual(qi_protocol.message_size(0x7F), 7)
        self.assertEqual(qi_protocol.message_size(0x80), 8)
        self.assertEqual(qi_protocol.message_size(0xDF), 19)
        self.assertEqual(qi_protocol.message_size(0xE0), 20)
        self.assertEqual(qi_protocol.message_size(0xFF), 27)

    def test_checksum_is_ones_complement_xor(self):
        self.assertEqual(qi_protocol.compute_checksum(bytes([0x03, 0x05])), 0xF9)
        self.assertEqual(qi_protocol.compute_checksum(bytes([0x02, 0x01])), 0xFC)

    def test_control_error_is_signed(self):
        notes = qi_protocol.annotate(self.packet(0x03, b"\x05"), "ask")
        self.assertEqual(len(notes), 1)
        self.assertIn("CE", notes[0])
        self.assertIn("控制误差", notes[0])
        self.assertIn("+5", notes[0])
        self.assertIn("0xF9 正确", notes[0])
        notes = qi_protocol.annotate(self.packet(0x03, b"\xfb"), "ask")
        self.assertIn("-5", notes[0])

    def test_ept_reason_is_chinese(self):
        notes = qi_protocol.annotate(self.packet(0x02, b"\x01"), "ask")
        self.assertIn("充电完成", notes[0])

    def test_received_power_16bit(self):
        notes = qi_protocol.annotate(self.packet(0x31, b"\x00\x00\x28"), "ask")
        self.assertIn("接收功率计数值 40", notes[0])
        self.assertIn("模式 正常", notes[0])

    def test_charging_status_percent(self):
        notes = qi_protocol.annotate(self.packet(0x05, b"\x55"), "ask")
        self.assertIn("85%", notes[0])

    def test_pt_identification(self):
        notes = qi_protocol.annotate(self.packet(0x30, b"\x23\x00\x0e"), "fsk")
        self.assertIn("版本 2.3", notes[0])
        self.assertIn("0x000E", notes[0])

    def test_fsk_null_packet(self):
        notes = qi_protocol.annotate(bytes([0x00, 0xFF]), "fsk")
        self.assertIn("空报文", notes[0])

    def test_bad_checksum_is_reported(self):
        notes = qi_protocol.annotate(bytes([0x03, 0x05, 0x00]), "ask")
        self.assertIn("校验和错误", notes[0])
        self.assertIn("应为 0xF9", notes[0])

    def test_truncated_packet_keeps_known_fields(self):
        notes = qi_protocol.annotate(bytes([0x31, 0x00]), "ask")
        # 3 字节的 RP 只收到 1 字节消息：仍然解析已知字节并注明长度不足
        self.assertIn("接收功率", notes[0])
        self.assertIn("数据不完整", notes[0])
        self.assertIn("2/4", notes[0])


class QiLineTests(unittest.TestCase):
    """日志行 -> 方向 + 字节 + 中文注释。"""

    def test_parse_hex_formats(self):
        for text in ("03 05", "03,05", "0x03 0x05", "0305"):
            self.assertEqual(qi_protocol.parse_hex(text), b"\x03\x05")
        self.assertEqual(qi_protocol.parse_hex("03 05 dBm"), b"\x03\x05")

    def test_direction_from_default_tags(self):
        result = qi_protocol.annotate_line("ASK 03 05 F9")
        self.assertEqual(result.direction, "ask")
        self.assertEqual(result.data, b"\x03\x05\xf9")
        result = qi_protocol.annotate_line("FSK: 30 23 00 0E E2")
        self.assertEqual(result.direction, "fsk")
        self.assertEqual(result.data, b"\x30\x23\x00\x0e\xe2")

    def test_custom_tags_and_pending_direction(self):
        result = qi_protocol.annotate_line("RX: 03 05 F9", "TX", "RX")
        self.assertEqual(result.direction, "fsk")
        self.assertEqual(result.data, b"\x03\x05\xf9")
        result = qi_protocol.annotate_line("RX", "TX", "RX")
        self.assertEqual(result.pending, "fsk")
        self.assertEqual(result.data, b"")
        result = qi_protocol.annotate_line(
            "03 05 F9", "TX", "RX", pending_dir="fsk"
        )
        self.assertEqual(result.direction, "fsk")
        self.assertEqual(result.data, b"\x03\x05\xf9")

    def test_timestamp_is_ignored(self):
        result = qi_protocol.annotate_line(
            "[12:00:00.123] 03 05 F9", pending_dir="ask"
        )
        self.assertEqual(result.data, b"\x03\x05\xf9")


class QiIgnoreFirstByteTests(unittest.TestCase):
    """忽略关键字后的第一个数字（逐行），而不是整段日志的第一条报文。"""

    def test_first_byte_after_keyword_is_dropped(self):
        result = qi_protocol.annotate_line(
            "Rx: 07 05 55", ask_tag="RX", fsk_tag="TX", ignore_first_byte=True
        )
        self.assertEqual(result.data, b"\x05\x55")
        self.assertEqual(result.ignored_first, 1)
        self.assertTrue(result.notes[0].startswith("ASK CHS"))

    def test_every_keyword_line_drops_its_own_first_byte(self):
        result = qi_protocol.annotate_line(
            "Rx: 07 05 55", ask_tag="RX", fsk_tag="TX", ignore_first_byte=True
        )
        self.assertEqual(result.data, b"\x05\x55")
        result = qi_protocol.annotate_line(
            "Rx: 02 03 05 F9", ask_tag="RX", fsk_tag="TX", ignore_first_byte=True
        )
        self.assertEqual(result.data, b"\x03\x05\xf9")
        self.assertEqual(result.ignored_first, 1)

    def test_pending_hex_line_is_not_trimmed(self):
        result = qi_protocol.annotate_line(
            "03 05 F9", pending_dir="ask", ignore_first_byte=True
        )
        self.assertEqual(result.data, b"\x03\x05\xf9")
        self.assertEqual(result.ignored_first, 0)

    def test_disabled_keeps_all_bytes(self):
        result = qi_protocol.annotate_line(
            "Rx: 07 05 55", ask_tag="RX", fsk_tag="TX"
        )
        self.assertEqual(result.data, b"\x07\x05\x55")


class QiMppTests(unittest.TestCase):
    """MPP 报文解析，以及 BPP 未定义时回退到 MPP。"""

    def test_bpp_falls_back_to_mpp(self):
        self.assertIn(
            "校准采集",
            qi_protocol.annotate(bytes([0x96, 0xAA, 0xBB]), "ask",
                                 protocol=qi_protocol.PROTOCOL_MPP)[0],
        )
        bpp = qi_protocol.annotate(
            bytes([0x96, 0xAA]), "ask", protocol=qi_protocol.PROTOCOL_BPP
        )[0]
        self.assertIn("校准采集", bpp)
        get = qi_protocol.annotate(
            bytes([0x28, 0x00, 0x06]), "ask", protocol=qi_protocol.PROTOCOL_BPP
        )[0]
        self.assertIn("充电状态", get)

    def test_charging_status_in_mpp(self):
        notes = qi_protocol.annotate(
            bytes([0x1F, 0x55]), "fsk", protocol=qi_protocol.PROTOCOL_MPP
        )
        self.assertIn("CHS", notes[0])
        self.assertIn("85%", notes[0])
        bpp = qi_protocol.annotate(
            bytes([0x1F, 0x55]), "fsk", protocol=qi_protocol.PROTOCOL_BPP
        )[0]
        self.assertIn("85%", bpp)

    def test_mode_selection_request(self):
        notes = qi_protocol.annotate(
            bytes([0x13, 0x01]), "ask", protocol=qi_protocol.PROTOCOL_MPP
        )
        self.assertIn("MSR", notes[0])
        self.assertIn("模式选择", notes[0])

    def test_eptr_and_error(self):
        notes = qi_protocol.annotate(
            bytes([0x0A, 0x00]), "fsk", protocol=qi_protocol.PROTOCOL_MPP
        )
        self.assertIn("功率模式切换", notes[0])
        notes = qi_protocol.annotate(
            bytes([0x01, 0x01]), "fsk", protocol=qi_protocol.PROTOCOL_MPP
        )
        self.assertIn("错误", notes[0])

    def test_eds_bitmap(self):
        notes = qi_protocol.annotate(
            bytes([0x29, 0x00, 0x02]), "ask", protocol=qi_protocol.PROTOCOL_MPP
        )
        self.assertIn("Qi 认证", notes[0])
        self.assertNotIn("0x", notes[0])

    def test_srq_power_loss_selector(self):
        notes = qi_protocol.annotate(
            bytes([0x20, 0xA0, 0x01]), "ask", protocol=qi_protocol.PROTOCOL_MPP
        )
        self.assertIn("SRQ", notes[0])
        self.assertIn("功率损耗统计", notes[0])

    def test_truncated_mpp_packet(self):
        notes = qi_protocol.annotate(
            bytes([0x96, 0xAA, 0xBB]), "ask", protocol=qi_protocol.PROTOCOL_MPP
        )
        self.assertIn("数据不完整", notes[0])
        self.assertIn("3/11", notes[0])

    def test_mpp_xid_fields(self):
        text = qi_protocol.annotate(
            bytes([0x81, 0xFE, 0x00, 0x11, 0xE9, 0x64, 0x64, 0x64, 0x10]),
            "ask",
        )[0]
        self.assertIn("全功能模式", text)
        self.assertIn("测量电压 9.78 V", text)
        self.assertIn("a0r=1.00", text)
        self.assertIn("a1r=1.00", text)
        self.assertIn("阈值 100", text)
        self.assertNotIn("FE 00 11", text)
        restricted = qi_protocol.annotate(
            bytes([0x81, 0xFE, 0x80, 0x11, 0xE9, 0x64, 0x64, 0x64, 0x10]),
            "ask",
        )[0]
        self.assertIn("受限模式", restricted)

    def test_mpp_xid_in_bpp_mode(self):
        text = qi_protocol.annotate(
            bytes([0x81, 0xFE, 0x00, 0x11, 0xE9, 0x64, 0x64, 0x64, 0x10]),
            "ask",
            protocol=qi_protocol.PROTOCOL_BPP,
        )[0]
        self.assertIn("测量电压 9.78 V", text)

    def test_get_parameter_meanings(self):
        text = qi_protocol.annotate(
            bytes([0x28, 0x00, 0x0A]), "ask",
            protocol=qi_protocol.PROTOCOL_MPP,
        )[0]
        self.assertIn("功率模式能力", text)
        text = qi_protocol.annotate(
            bytes([0x28, 0x00, 0x06]), "ask",
            protocol=qi_protocol.PROTOCOL_MPP,
        )[0]
        self.assertIn("充电状态", text)
        self.assertNotIn("0x06", text)
        self.assertNotIn("请求头", text)

    def test_srq_parameter_meanings(self):
        rep_text = qi_protocol.annotate(
            bytes([0x20, 0x05, 0x0C]), "ask",
            protocol=qi_protocol.PROTOCOL_MPP,
        )[0]
        self.assertIn("2.4 s", rep_text)
        self.assertNotIn("请求码", rep_text)
        power = qi_protocol.annotate(
            bytes([0x20, 0xF3, 0xFA]), "ask",
            protocol=qi_protocol.PROTOCOL_MPP,
        )[0]
        self.assertIn("25.0 W", power)
        detect = qi_protocol.annotate(
            bytes([0x20, 0xF8, 0x01]), "ask",
            protocol=qi_protocol.PROTOCOL_MPP,
        )[0]
        self.assertIn("100 ms", detect)

    def test_pla2_plap_plap2_and_matedq(self):
        pla2 = qi_protocol.annotate(
            bytes([0x88, 0x00, 0x31, 0xA9, 0x2F, 0x2D, 0x46, 0x50, 0x02, 0x9E]),
            "ask",
            protocol=qi_protocol.PROTOCOL_MPP,
        )[0]
        self.assertIn("估计接收功率 12.7 W", pla2)
        self.assertIn("整流功率 12.1 W", pla2)
        self.assertIn("整流电压 18.00 V", pla2)
        self.assertIn("整流电流 670 mA", pla2)
        self.assertNotIn("原始数据", pla2)
        plap = qi_protocol.annotate(
            bytes([0x78, 0x00, 0x00, 0x64, 0x01, 0x7F, 0x27, 0x10]),
            "ask",
            protocol=qi_protocol.PROTOCOL_MPP,
        )[0]
        self.assertIn("100", plap)
        self.assertIn("383", plap)
        self.assertIn("10000", plap)
        plap2 = qi_protocol.annotate(
            bytes([0x90, 0x00, 0x4E, 0x20, 0x08, 0x6D, 0xF3, 0x2B, 0x00, 0x04, 0x7C]),
            "ask",
            protocol=qi_protocol.PROTOCOL_MPP,
        )[0]
        self.assertIn("固定系数 20000", plap2)
        self.assertIn("IRECT=-3285", plap2)
        self.assertIn("VRECT=1148", plap2)
        matedq = qi_protocol.annotate(
            bytes([0xA8, 0x00, 0x00, 0x00, 0x00, 0x64, 0x00, 0x64, 0x00,
                   0x00, 0x00, 0x00, 0x00, 0x00]),
            "ask",
            protocol=qi_protocol.PROTOCOL_MPP,
        )[0]
        self.assertIn("g0=0.000", matedq)
        self.assertIn("g1=0.100", matedq)
        self.assertIn("d0=0.100", matedq)

    def test_fsk_mode_status_packets(self):
        modes = qi_protocol.annotate(
            bytes([0x5A, 0x08, 0x30, 0x31, 0x00, 0x00]),
            "fsk",
            protocol=qi_protocol.PROTOCOL_MPP,
        )[0]
        self.assertIn("标称功率模式", modes)
        self.assertIn("高", modes)
        status = qi_protocol.annotate(
            bytes([0x23, 0x01, 0x00]), "fsk",
            protocol=qi_protocol.PROTOCOL_MPP,
        )[0]
        self.assertIn("处理中", status)
        self.assertIn("无错误", status)

    def test_prx_ecap_parameters(self):
        text = qi_protocol.annotate(
            bytes([0x84, 0x00, 0x00, 0x00, 0x0A, 0x00, 0x00, 0x00, 0x00]),
            "ask",
            protocol=qi_protocol.PROTOCOL_MPP,
        )[0]
        self.assertIn("最低充电功率 5.0 W", text)
        self.assertIn("并发数据流 0", text)


class QiDisplayTests(unittest.TestCase):
    """app.SerialApp._qi_display：按行缓冲、跨块拼接、注释紧跟原文。"""

    def setUp(self):
        import app as appmod

        self.app = appmod.SerialApp.__new__(appmod.SerialApp)
        self.app.cfg = {
            "qi_enabled": True,
            "qi_ask_tag": "ASK",
            "qi_fsk_tag": "FSK",
            "qi_default_dir": "auto",
            "qi_ignore_first": False,
            "qi_protocol": "bpp",
        }
        self.app._qi_buffer = ""
        self.app._qi_pending = None
        self.app._qi_last_data = 0.0

    def test_partial_line_is_buffered_until_newline(self):
        self.assertEqual(self.app._qi_display("ASK 03 05"), "")
        out = self.app._qi_display(" F9\r\n")
        self.assertIn("ASK 03 05 F9", out)
        self.assertIn("控制误差", out)
        self.assertLess(out.index("ASK 03 05 F9"), out.index("控制误差"))
        self.assertTrue(out.endswith("\n"))

    def test_crlf_split_across_chunks(self):
        self.assertEqual(self.app._qi_display("ASK 03 05 F9\r"), "")
        out = self.app._qi_display("\n")
        self.assertIn("控制误差", out)

    def test_disabled_returns_text_unchanged(self):
        self.app.cfg["qi_enabled"] = False
        self.assertEqual(
            self.app._qi_display("ASK 03 05 F9\r\n"), "ASK 03 05 F9\r\n"
        )

    def test_two_packets_get_two_notes(self):
        out = self.app._qi_display("ASK 03 05 F9\r\nFSK 30 23 00 0E E2\r\n")
        self.assertEqual(out.count("\u2514"), 2)
        self.assertIn("ASK CE", out)
        self.assertIn("FSK ID", out)

    def test_plain_text_untouched(self):
        self.assertEqual(self.app._qi_display("hello\r\n"), "hello\r\n")

    def test_ignore_first_byte_option(self):
        self.app.cfg["qi_ignore_first"] = True
        out = self.app._qi_display("ASK 07 05 55\r\n")
        self.assertIn("85%", out)
        self.assertNotIn("已忽略", out)


class QiConfigTests(unittest.TestCase):
    """配置读写：QI 各项要能保存，非法值要回退。"""

    def setUp(self):
        import tempfile

        import app as appmod

        self.appmod = appmod
        self.temp_dir = tempfile.mkdtemp(prefix="uartxsx_qi_cfg_")
        self._old_path = appmod.CONFIG_PATH
        appmod.CONFIG_PATH = os.path.join(self.temp_dir, "config.json")

    def tearDown(self):
        self.appmod.CONFIG_PATH = self._old_path

    def test_defaults_are_disabled(self):
        data = self.appmod.load_config()
        self.assertFalse(data["qi_enabled"])
        self.assertEqual(data["qi_ask_tag"], "ASK")
        self.assertEqual(data["qi_fsk_tag"], "FSK")
        self.assertEqual(data["qi_default_dir"], "auto")
        self.assertEqual(data["qi_protocol"], "auto")
        self.assertFalse(data["qi_ignore_first"])

    def test_round_trip_and_illegal_direction(self):
        data = self.appmod.load_config()
        data["qi_enabled"] = True
        data["qi_ask_tag"] = " RX "
        data["qi_fsk_tag"] = "TX"
        data["qi_default_dir"] = "bogus"
        data["qi_protocol"] = "mpp"
        data["qi_ignore_first"] = True
        self.appmod.save_config(data)
        saved = self.appmod.load_config()
        self.assertTrue(saved["qi_enabled"])
        self.assertEqual(saved["qi_ask_tag"], "RX")
        self.assertEqual(saved["qi_fsk_tag"], "TX")
        self.assertEqual(saved["qi_default_dir"], "auto")
        self.assertEqual(saved["qi_protocol"], "mpp")
        self.assertTrue(saved["qi_ignore_first"])

    def test_illegal_protocol_falls_back(self):
        data = self.appmod.load_config()
        data["qi_protocol"] = "mppx"
        self.appmod.save_config(data)
        self.assertEqual(self.appmod.load_config()["qi_protocol"], "auto")


class QiCrcTests(unittest.TestCase):
    def test_aug_ccitt_check_value(self):
        self.assertEqual(qi_protocol.crc16_aug_ccitt(b"123456789"), 0xE5CC)

    def test_wpid_spec_example(self):
        segment = bytes.fromhex("ABCDEF")
        self.assertEqual(qi_protocol.crc16_aug_ccitt(segment), 0x30A8)
        body = bytes([0x54]) + segment + bytes.fromhex("30A8")
        packet = body + bytes([qi_protocol.compute_checksum(body)])
        text = qi_protocol.annotate(packet, "ask")[0]
        self.assertIn("0x30A8", text)
        self.assertIn("正确", text)


class QiNoChecksumTests(unittest.TestCase):
    """现场抓包只有 头+数据（无校验和），以及 8 位响应模式。"""

    def test_packet_without_checksum(self):
        notes = qi_protocol.annotate(bytes([0x05, 0x55]), "ask")
        self.assertIn("85%", notes[0])
        self.assertNotIn("校验和", notes[0])

    def test_packet_without_checksum_pt_id(self):
        notes = qi_protocol.annotate(bytes([0x30, 0x21, 0x00, 0x18]), "fsk")
        self.assertIn("版本 2.1", notes[0])
        self.assertIn("0x0018", notes[0])
        self.assertNotIn("校验和", notes[0])

    def test_response_patterns(self):
        for value, name in (
            (0xFF, "ACK"), (0x00, "NAK"), (0x55, "ND"), (0x33, "ATN")
        ):
            notes = qi_protocol.annotate(bytes([value]), "fsk")
            self.assertIn("响应模式", notes[0])
            self.assertIn(name, notes[0])

    def test_consecutive_packets_without_checksum(self):
        notes = qi_protocol.annotate(
            bytes([0x05, 0x55, 0x05, 0x32, 0x22, 0x00, 0x32]), "ask"
        )
        self.assertEqual(len(notes), 3)
        self.assertIn("85%", notes[0])
        self.assertIn("50%", notes[1])
        self.assertIn("Q = 50", notes[2])


class QiLogParseTests(unittest.TestCase):
    """整段日志解析：RX/TX 关键字、逐行忽略首字节、普通行过滤。"""

    def test_rx_tx_keywords(self):
        import qi_report

        text = (
            "17:29:48.89 Cnt:1\n"
            "Rx: 05 55\n"
            "Tx: 30 21 00 18\n"
            "[17:29:49.10] Tx: FF\n"
            "CE=85\n"
        )
        result = qi_report.parse_log_text(text, ask_tag="RX", fsk_tag="TX")
        self.assertEqual(result.packets, 3)
        self.assertIn("85%", result.annotated)
        self.assertIn("版本 2.1", result.annotated)
        self.assertIn("ACK", result.annotated)
        self.assertNotIn("Cnt:1", result.annotated)

    def test_ignore_first_byte_per_line(self):
        import qi_report

        text = "Rx: 07 05 55\nRx: 07 03 12\n"
        result = qi_report.parse_log_text(
            text, ask_tag="RX", fsk_tag="TX", ignore_first_byte=True
        )
        self.assertEqual(result.ignored, 2)
        self.assertEqual(result.packets, 2)
        self.assertIn("85%", result.annotated)
        self.assertIn("CE", result.annotated)
        self.assertNotIn("已忽略", result.annotated)

    def test_mpp_protocol_option(self):
        import qi_report

        # MPP 的 CHS 是发射端（TX/FSK）报文；BPP 下同一头字节不是 CHS
        text = "Tx: 1F 55\n"
        result = qi_report.parse_log_text(
            text, ask_tag="RX", fsk_tag="TX",
            protocol=qi_protocol.PROTOCOL_MPP,
        )
        self.assertIn("CHS", result.annotated)
        bpp = qi_report.parse_log_text(
            text, ask_tag="RX", fsk_tag="TX", protocol=qi_protocol.PROTOCOL_BPP
        )
        self.assertIn("充电状态", bpp.annotated)

    def test_only_packets_keeps_other_lines_when_disabled(self):
        import qi_report

        result = qi_report.parse_log_text(
            "hello\nASK 03 05 F9\n", only_packets=False
        )
        self.assertIn("hello", result.annotated)


class QiAutoTests(unittest.TestCase):
    """MPP 常见头在自动模式下应按 MPP 解析。"""

    def test_mpp_headers_autodetect(self):
        cases = (
            ("ask", bytes([0x19, 0x00]), "XCE"),
            ("ask", bytes([0x88, 0x00, 0x2F, 0x2D, 0x46, 0x50, 0x02, 0x9E, 0x00, 0x00]), "PLA_2"),
            ("ask", bytes([0x28, 0x00, 0x06]), "GET"),
            ("ask", bytes([0x58, 0x00, 0x01]), "REPORT"),
        )
        for direction, data, expect in cases:
            with self.subTest(header=data[0]):
                note = qi_protocol.annotate(data, direction)[0]
                self.assertIn(expect, note)

    def test_channel_and_id_prefix_lines(self):
        line = qi_protocol.annotate_line("14:30:08.94 ch:003e 19 00", ask_tag="RX")
        self.assertEqual(line.data, bytes([0x19, 0x00]))
        self.assertIn("XCE", " ".join(line.notes))
        line = qi_protocol.annotate_line(
            "id:71 22 00 5a ee 54 98 6a", ask_tag="RX"
        )
        self.assertEqual(line.data, bytes([0x71, 0x22, 0x00, 0x5A, 0xEE, 0x54, 0x98, 0x6A]))
        self.assertIn("ID", " ".join(line.notes))

    def test_ignore_first_parses_only_one(self):
        line = qi_protocol.annotate_line(
            "RX: 07 01 05 55", ask_tag="RX", fsk_tag="TX", ignore_first_byte=True
        )
        self.assertEqual(line.data, bytes([0x01, 0x05, 0x55]))
        self.assertEqual(len(line.notes), 1)

    def test_ignore_ch_prefix_token(self):
        line = qi_protocol.annotate_line(
            "14:30:02.94 ch:003f 71 22 00 5A",
            ask_tag="ch",
            fsk_tag="id",
            ignore_first_byte=True,
        )
        self.assertEqual(line.data, bytes([0x71, 0x22, 0x00, 0x5A]))
        self.assertEqual(line.ignored_first, 2)
        text = " ".join(line.notes)
        self.assertIn("ID", text)
        self.assertIn("数据不完整", text)
        self.assertNotIn("0x3F", text)
        self.assertEqual(len(line.notes), 1)

    def test_auto_keeps_bpp_log(self):
        import os
        import qi_report
        path = os.path.join(os.path.dirname(__file__), "qi log.txt")
        text = io.open(path, encoding="utf-8").read()
        result = qi_report.parse_log_text(text, ask_tag="RX", fsk_tag="TX")
        self.assertEqual(result.packets, 1200)
        self.assertIn("ASK CE 控制误差", result.annotated)
        self.assertNotIn("XCE", result.annotated)


if __name__ == "__main__":
    unittest.main()
