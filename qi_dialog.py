# -*- coding: utf-8 -*-
"""QI 协议解析设置窗口。

接收日志里的每个数据包如果带方向标识（默认 ``ASK`` / ``FSK``），
就按对应方向与协议（BPP/EPP 或 MPP）的头表解析，并在 log 框里追加中文含义。
所有修改即时生效并自动保存，不需要点“保存”。
"""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk
from typing import Dict, Optional, Tuple

import qi_protocol
import theme

DEFAULT_SETTINGS: Dict[str, object] = {
    "enabled": False,
    "ask_tag": qi_protocol.DEFAULT_ASK_TAG,
    "fsk_tag": qi_protocol.DEFAULT_FSK_TAG,
    "default_dir": "auto",
    "ignore_first": False,
    "protocol": qi_protocol.DEFAULT_PROTOCOL,
}

_DIR_LABELS = (
    ("auto", "自动：只看标识符"),
    (qi_protocol.ASK, "固定按 ASK（接收端 → 发射端）"),
    (qi_protocol.FSK, "固定按 FSK（发射端 → 接收端）"),
)
_LABEL_TO_DIR = {label: value for value, label in _DIR_LABELS}

_PROTOCOL_LABELS = (
    (qi_protocol.PROTOCOL_AUTO, qi_protocol.PROTOCOL_LABELS[qi_protocol.PROTOCOL_AUTO]),
    (qi_protocol.PROTOCOL_BPP, qi_protocol.PROTOCOL_LABELS[qi_protocol.PROTOCOL_BPP]),
    (qi_protocol.PROTOCOL_MPP, qi_protocol.PROTOCOL_LABELS[qi_protocol.PROTOCOL_MPP]),
)
_PROTOCOL_LABEL_TO_VALUE = {label: value for value, label in _PROTOCOL_LABELS}


class QiDialog:
    """协议类型、启用开关、两个方向标识符、默认方向、逐行忽略首字节。"""

    def __init__(
        self,
        parent: tk.Misc,
        settings: Optional[Dict[str, object]] = None,
        on_apply=None,
        on_report=None,
    ) -> None:
        self.parent = parent
        self.on_apply = on_apply
        self.on_report = on_report
        self._save_after: Optional[str] = None

        current = dict(DEFAULT_SETTINGS)
        current.update(settings or {})

        self.win = tk.Toplevel(parent)
        self.win.title("QI 协议解析")
        self.win.configure(bg=theme.BG)
        self.win.transient(parent)
        self.win.minsize(660, 640)
        self.win.geometry("720x700")
        self._center()
        self.win.protocol("WM_DELETE_WINDOW", self._close)
        self.win.bind("<Escape>", lambda _e: self._close())

        self.enabled_var = tk.BooleanVar(value=bool(current["enabled"]))
        self.ignore_first_var = tk.BooleanVar(
            value=bool(current.get("ignore_first", False))
        )
        self.ask_var = tk.StringVar(value=str(current["ask_tag"]))
        self.fsk_var = tk.StringVar(value=str(current["fsk_tag"]))
        label = "自动：只看标识符"
        for value, text in _DIR_LABELS:
            if value == str(current["default_dir"]):
                label = text
                break
        self.dir_var = tk.StringVar(value=label)
        protocol = str(current.get("protocol", qi_protocol.DEFAULT_PROTOCOL))
        protocol_label = qi_protocol.PROTOCOL_LABELS.get(
            protocol, qi_protocol.PROTOCOL_LABELS[qi_protocol.DEFAULT_PROTOCOL]
        )
        self.protocol_var = tk.StringVar(value=protocol_label)
        self.test_var = tk.StringVar(value="ASK 03 05 F9")
        self.error_var = tk.StringVar(value="")

        self._build_ui()
        self.win.grab_set()
        for var in (
            self.enabled_var,
            self.ignore_first_var,
            self.ask_var,
            self.fsk_var,
            self.dir_var,
            self.protocol_var,
        ):
            var.trace_add("write", self._schedule_apply)

    # ------------------------------------------------------------------
    # 界面
    # ------------------------------------------------------------------
    def _build_ui(self) -> None:
        header = tk.Frame(self.win, bg=theme.BG)
        header.pack(fill=tk.X, padx=22, pady=(18, 8))
        ttk.Label(header, text="QI 协议解析", style="Title.TLabel").pack(side=tk.LEFT)
        ttk.Label(
            header,
            text="Qi 2.3.1 · 报文 = 头 + 数据（校验和可选，长度不足也解析）",
            style="Muted.TLabel",
        ).pack(side=tk.LEFT, padx=(12, 0), pady=(5, 0))

        main = theme.card(self.win)
        main.pack(fill=tk.X, padx=22)

        check = tk.Checkbutton(
            main,
            text="启用：log 框在每个数据包后面追加中文含义",
            variable=self.enabled_var,
            bg=theme.CARD,
            fg=theme.TEXT,
            activebackground=theme.CARD,
            activeforeground=theme.TEXT,
            selectcolor=theme.CARD_ALT,
            anchor="w",
            bd=0,
            highlightthickness=0,
            font=theme.ui_font(9),
        )
        check.pack(anchor="w", padx=14, pady=(12, 6))

        ignore = tk.Checkbutton(
            main,
            text="忽略关键字后的第一个数字（整段，如 ch:003f 里的 003f）",
            variable=self.ignore_first_var,
            bg=theme.CARD,
            fg=theme.TEXT,
            activebackground=theme.CARD,
            activeforeground=theme.TEXT,
            selectcolor=theme.CARD_ALT,
            anchor="w",
            bd=0,
            highlightthickness=0,
            font=theme.ui_font(9),
        )
        ignore.pack(anchor="w", padx=14, pady=(0, 6))

        row = tk.Frame(main, bg=theme.CARD)
        row.pack(fill=tk.X, padx=14, pady=(2, 2))
        ttk.Label(row, text="协议类型", style="Card.TLabel").pack(side=tk.LEFT)
        ttk.Combobox(
            row,
            textvariable=self.protocol_var,
            values=[text for _value, text in _PROTOCOL_LABELS],
            width=30,
            state="readonly",
        ).pack(side=tk.LEFT, padx=(8, 0))
        ttk.Label(
            row,
            text="（MPP 的头表与 BPP/EPP 不同）",
            style="CardMuted.TLabel",
        ).pack(side=tk.LEFT, padx=(8, 0))

        tags = tk.Frame(main, bg=theme.CARD)
        tags.pack(fill=tk.X, padx=14)
        ttk.Label(tags, text="ASK 标识符", style="Card.TLabel").grid(
            row=0, column=0, sticky="w", pady=4
        )
        ttk.Entry(tags, textvariable=self.ask_var, width=12).grid(
            row=0, column=1, sticky="w", padx=(8, 24), pady=4
        )
        ttk.Label(tags, text="FSK 标识符", style="Card.TLabel").grid(
            row=0, column=2, sticky="w", pady=4
        )
        ttk.Entry(tags, textvariable=self.fsk_var, width=12).grid(
            row=0, column=3, sticky="w", padx=(8, 0), pady=4
        )
        ttk.Label(
            tags, text="（日志中标识方向的前缀，可留空）", style="CardMuted.TLabel"
        ).grid(row=1, column=0, columnspan=4, sticky="w")

        direction = tk.Frame(main, bg=theme.CARD)
        direction.pack(fill=tk.X, padx=14, pady=(8, 2))
        ttk.Label(
            direction, text="没有标识符时", style="Card.TLabel"
        ).pack(side=tk.LEFT)
        ttk.Combobox(
            direction,
            textvariable=self.dir_var,
            values=[text for _value, text in _DIR_LABELS],
            width=28,
            state="readonly",
        ).pack(side=tk.LEFT, padx=(8, 0))

        ttk.Label(
            main,
            text="例：ASK 03 05 F9（CE 控制误差 +5）、FSK: 31 00 03 20；"
                 "也支持 0x 前缀、逗号和连续十六进制。",
            style="Tiny.TLabel",
        ).pack(anchor="w", padx=14, pady=(8, 4))
        ttk.Label(
            main,
            text="启用后，收到的报文仍原样显示；含义另起一行，以 └ 开头。",
            style="Tiny.TLabel",
        ).pack(anchor="w", padx=14, pady=(0, 12))

        self._build_test_card()

        footer = tk.Frame(self.win, bg=theme.BG)
        footer.pack(fill=tk.X, padx=22, pady=14)
        ttk.Label(
            footer, textvariable=self.error_var, style="Muted.TLabel",
            foreground=theme.ERROR,
        ).pack(side=tk.LEFT)
        if self.on_report is not None:
            ttk.Button(
                footer,
                text="解析日志…",
                style="Soft.TButton",
                command=self.on_report,
            ).pack(side=tk.LEFT, padx=(12, 0))
        ttk.Button(footer, text="关闭", command=self._close).pack(side=tk.RIGHT)
        ttk.Label(
            footer, text="修改后自动保存", style="Muted.TLabel",
        ).pack(side=tk.RIGHT, padx=(0, 12))

    def _build_test_card(self) -> None:
        card = theme.card(self.win)
        card.pack(fill=tk.BOTH, expand=True, padx=22, pady=(12, 0))
        ttk.Label(card, text="解析测试", style="CardTitle.TLabel").pack(
            anchor="w", padx=14, pady=(10, 6)
        )
        row = tk.Frame(card, bg=theme.CARD)
        row.pack(fill=tk.X, padx=14)
        entry = ttk.Entry(row, textvariable=self.test_var)
        entry.pack(side=tk.LEFT, fill=tk.X, expand=True)
        entry.bind("<Return>", lambda _e: self._test())
        ttk.Button(
            row, text="解析", style="Soft.TButton", command=self._test
        ).pack(side=tk.LEFT, padx=(8, 0))

        body = tk.Frame(card, bg=theme.CARD)
        body.pack(fill=tk.BOTH, expand=True, padx=14, pady=(8, 12))
        self.output = tk.Text(
            body,
            height=6,
            wrap="word",
            bd=0,
            highlightthickness=1,
            highlightbackground=theme.DIVIDER,
            bg=theme.CARD_ALT,
            fg=theme.TEXT,
            font=theme.mono_font(9),
            padx=8,
            pady=6,
        )
        self.output.pack(fill=tk.BOTH, expand=True)

    # ------------------------------------------------------------------
    # 行为
    # ------------------------------------------------------------------
    def _center(self) -> None:
        self.win.update_idletasks()
        width = self.win.winfo_width()
        height = self.win.winfo_height()
        parent = self.parent.winfo_toplevel()
        x = parent.winfo_rootx() + max(0, (parent.winfo_width() - width) // 2)
        y = parent.winfo_rooty() + max(0, (parent.winfo_height() - height) // 2)
        self.win.geometry("+%d+%d" % (x, y))

    def _read_values(self) -> Tuple[bool, str, str, str, bool, str]:
        ask_tag = self.ask_var.get().strip()
        fsk_tag = self.fsk_var.get().strip()
        enabled = bool(self.enabled_var.get())
        direction = _LABEL_TO_DIR.get(self.dir_var.get(), "auto")
        protocol = _PROTOCOL_LABEL_TO_VALUE.get(
            self.protocol_var.get(), qi_protocol.DEFAULT_PROTOCOL
        )
        return (
            enabled,
            ask_tag,
            fsk_tag,
            direction,
            bool(self.ignore_first_var.get()),
            protocol,
        )

    def _validate(self, values: Tuple[bool, str, str, str, bool, str]) -> bool:
        enabled, ask_tag, fsk_tag, direction, _ignore, _protocol = values
        if any(ch.isspace() for ch in ask_tag) or any(ch.isspace() for ch in fsk_tag):
            self.error_var.set("标识符不能包含空白字符。")
            return False
        if ask_tag and fsk_tag and ask_tag.lower() == fsk_tag.lower():
            self.error_var.set("ASK 与 FSK 标识符不能相同。")
            return False
        if enabled and not ask_tag and not fsk_tag and direction == "auto":
            self.error_var.set("启用后请填写至少一个标识符，或选择固定方向。")
            return False
        self.error_var.set("")
        return True

    def _schedule_apply(self, *_args) -> None:
        if self._save_after is not None:
            try:
                self.win.after_cancel(self._save_after)
            except tk.TclError:
                pass
        self._save_after = self.win.after(220, self._apply_live)

    def _apply_live(self) -> None:
        self._save_after = None
        values = self._read_values()
        if not self._validate(values):
            return
        if self.on_apply is not None:
            self.on_apply(*values)

    def _test(self) -> None:
        enabled, ask_tag, fsk_tag, direction, ignore_first, protocol = (
            self._read_values()
        )
        del enabled
        pending = None if direction == "auto" else direction
        result = qi_protocol.annotate_line(
            self.test_var.get(),
            ask_tag,
            fsk_tag,
            pending_dir=pending,
            ignore_first_byte=ignore_first,
            protocol=protocol,
        )
        self.output.delete("1.0", tk.END)
        if result.notes:
            self.output.insert("1.0", "\n".join(result.notes))
        elif result.direction and not result.data:
            self.output.insert(
                "1.0", "已识别方向 %s，但行内没有十六进制数据。"
                % qi_protocol.DIRECTION_LABELS[result.direction]
            )
        else:
            self.output.insert(
                "1.0",
                "未识别到 QI 报文。\n"
                "请检查：标识符是否与日志一致；标识符后面是否跟着十六进制字节；\n"
                "或者把“没有标识符时”设为固定方向。",
            )

    def _save(self) -> None:
        self._apply_live()
        self._close()

    def _close(self) -> None:
        if self._save_after is not None:
            try:
                self.win.after_cancel(self._save_after)
            except tk.TclError:
                pass
            self._save_after = None
            self._apply_live()
        try:
            self.win.grab_release()
        except tk.TclError:
            pass
        self.win.destroy()
