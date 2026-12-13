"""Dynamic SVG status & uptime badge generator for README and website embeds."""

from __future__ import annotations

import html


def render_badge_svg(label: str, value: str, color: str = "#10b981") -> str:
    safe_label = html.escape(label[:40])
    safe_value = html.escape(value[:40])
    safe_color = color if color.startswith("#") and len(color) in {4, 7} else "#10b981"

    label_w = max(56, len(label) * 7 + 18)
    value_w = max(62, len(value) * 7 + 18)
    total_w = label_w + value_w
    label_x = label_w // 2
    value_x = label_w + value_w // 2

    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="{total_w}" height="22" role="img" aria-label="{safe_label}: {safe_value}">
  <title>{safe_label}: {safe_value}</title>
  <linearGradient id="s" x2="0" y2="100%">
    <stop offset="0" stop-color="#fff" stop-opacity=".12"/>
    <stop offset="1" stop-opacity=".12"/>
  </linearGradient>
  <clipPath id="r">
    <rect width="{total_w}" height="22" rx="4" fill="#fff"/>
  </clipPath>
  <g clip-path="url(#r)">
    <rect width="{label_w}" height="22" fill="#18181b"/>
    <rect x="{label_w}" width="{value_w}" height="22" fill="{safe_color}"/>
    <rect width="{total_w}" height="22" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif" font-size="11" font-weight="600">
    <text x="{label_x}" y="15" fill="#e4e4e7">{safe_label}</text>
    <text x="{value_x}" y="15" fill="#ffffff">{safe_value}</text>
  </g>
</svg>"""
