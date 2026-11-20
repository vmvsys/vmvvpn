#!/usr/bin/env python3
"""Проверка контраста WCAG для палитры из internal/ui/web/app.css.
Текст: не менее 4.5:1 (AA). Элементы интерфейса (рамки полей, кольца кнопки, фокус): не менее 3:1.
Запуск: python3 scripts/contrast.py  (код выхода 1, если есть нарушения)."""
import re, sys, pathlib

css = pathlib.Path(__file__).resolve().parent.parent.joinpath("internal/ui/web/app.css").read_text(encoding="utf8")

def block(selector):
    m = re.search(re.escape(selector) + r"\s*\{(.*?)\n\}", css, re.S)
    return dict(re.findall(r"--([\w-]+):\s*(#[0-9a-fA-F]{6})", m.group(1)))

light = block(":root")
dark = {**light, **block(':root[data-theme="dark"]')}

def lum(h):
    c = [int(h[i:i+2], 16) / 255 for i in (1, 3, 5)]
    c = [v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4 for v in c]
    return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]

def ratio(a, b):
    la, lb = sorted((lum(a), lum(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)

TEXT = 4.5
UI = 3.0
pairs = [
    ("text", "bg", TEXT), ("text", "card", TEXT),
    ("text-2", "bg", TEXT), ("text-2", "card", TEXT),
    ("on-accent", "accent", TEXT),
    ("ok", "card", TEXT), ("warn", "card", TEXT), ("err", "card", TEXT),
    ("ok", "bg", TEXT), ("warn", "bg", TEXT), ("err", "bg", TEXT),
    ("on-state", "ok", TEXT),
    ("ctl-stroke", "ctl-fill", UI), ("ctl-stroke", "card", UI),
    ("off", "card", UI), ("off", "bg", UI),
    ("warn-ring", "bg", UI), ("warn-ring", "card", UI),
    ("err", "card", UI), ("ok", "card", UI),
    ("focus", "bg", UI), ("focus", "card", UI),
    ("accent", "bg", UI),
]
bad = 0
for name, pal in (("светлая", light), ("тёмная", dark)):
    print(f"\n== {name} тема ==")
    for fg, bg, need in pairs:
        if fg not in pal or bg not in pal:
            continue
        r = ratio(pal[fg], pal[bg])
        ok = r >= need
        bad += not ok
        print(f"{'OK ' if ok else 'НЕТ'} {fg:11s} {pal[fg]} на {bg:10s} {pal[bg]}  {r:5.2f}:1  (нужно ≥ {need})")
print("\nНарушений:", bad)
sys.exit(1 if bad else 0)
