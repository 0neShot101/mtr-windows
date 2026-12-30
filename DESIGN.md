# Design contract: HTML report

The report is one HTML file that a customer attaches to a support ticket. It has no scripts and loads nothing from the network.

## Primary user decision

A support engineer decides, within seconds, whether there is a fault and which network owns it.

## Density

Balanced. The hop table is compact; the verdict above it has room.

## Tokens

| Token | Light | Dark | Use |
|---|---|---|---|
| `--page` | `#ffffff` | `#0d1318` | Page background; the dark value is the logo's background |
| `--raised` | `#f4f6f8` | `#151d24` | Table header, chart background |
| `--line` | `#d8dee4` | `#2a353f` | 1 px hairlines |
| `--text` | `#15202b` | `#e6ebf0` | Values and body text |
| `--muted` | `#55626f` | `#9aa8b5` | Labels and secondary text |
| `--accent` | `#2563eb` | `#6ea0f8` | Latency line, links and focus |
| `--good` | `#15803d` | `#34c76a` | Healthy verdict |
| `--info` | `#55626f` | `#9aa8b5` | Harmless notes |
| `--warning` | `#9a5b00` | `#f0b040` | Threshold passed |
| `--critical` | `#c02020` | `#ff7b72` | Fault, lost probes |

One accent. Status colours appear only on the verdict, on finding labels and on values past a threshold.

## Typography

- Headings and body: `"Segoe UI", system-ui, sans-serif`
- Addresses, raw data: `"Cascadia Mono", Consolas, monospace`
- Sizes: 28 px verdict (22 px on phones), 16 px section heading, 15 px finding title, 14 px body, 13 px table and labels

## Rules that matter most here

1. Status first, then evidence, then raw data. The verdict names the fault, the hop and the responsible network.
2. Colour stays quiet: a healthy report is neutral apart from its verdict.
3. All numbers use `tabular-nums`; numeric columns are right-aligned.
4. Addresses and host names are never truncated. They wrap.
5. No nested cards. Hairlines and space separate the sections.
