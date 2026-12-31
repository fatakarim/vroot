#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""
scripts/gen_readme_svgs.py - Generate and verify all mobile-first (560px viewBox)
animated neon SVGs in docs/assets/ plus the 1280x640 OpenGraph social preview
directly from C sources & tests.

Dynamic single source of truth (via scripts/gen_syscall_board.py):
  - src/vroot.h    (VROOT_VERSION)
  - src/vkernel.c  (vk_all count)
  - src/sandbox.c  (hard-denied, mediated, strict allowlist counts)
  - tests/         (security test count)

Usage:
  python3 scripts/gen_readme_svgs.py          # Regenerate all 25 SVGs in docs/assets/
  python3 scripts/gen_readme_svgs.py --check  # Verify docs/assets/*.svg are in sync
"""
import argparse
import html
import math
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "assets"
sys.path.insert(0, str(ROOT / "scripts"))
import gen_syscall_board as gsb  # noqa: E402

W = 560
FONT_SANS = "'DejaVu Sans', 'Segoe UI', system-ui, -apple-system, Roboto, sans-serif"
FONT_MONO = "'DejaVu Sans Mono', 'JetBrains Mono', ui-monospace, Menlo, monospace"


def render_all(ver: str, vk_n: int, deny_n: int, notif_n: int, strict_allow_n: int, union_n: int, sec_tests_n: int) -> dict[str, str]:
    svgs: dict[str, str] = {}

    def save(name: str, svg: str) -> None:
        svgs[name] = svg

    # -----------------------------------------------------------------------
    # 1. DIVIDER (560 x 18)
    # -----------------------------------------------------------------------
    save("divider.svg", f"""<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="18" viewBox="0 0 {W} 18">
  <defs>
    <linearGradient id="dLine" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="#22d3ee" stop-opacity="0"/>
      <stop offset="28%" stop-color="#22d3ee" stop-opacity="0.9"/>
      <stop offset="50%" stop-color="#818cf8" stop-opacity="1"/>
      <stop offset="72%" stop-color="#34d399" stop-opacity="0.9"/>
      <stop offset="100%" stop-color="#34d399" stop-opacity="0"/>
    </linearGradient>
    <linearGradient id="dBeam" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="#22d3ee" stop-opacity="0"/>
      <stop offset="50%" stop-color="#ffffff" stop-opacity="0.95"/>
      <stop offset="100%" stop-color="#34d399" stop-opacity="0"/>
    </linearGradient>
  </defs>
  <style><![CDATA[
    .sweep {{ animation: dSweep 3.8s ease-in-out infinite; }}
    @keyframes dSweep {{ 0% {{ transform: translateX(-160px); }} 100% {{ transform: translateX(620px); }} }}
  ]]></style>
  <line x1="12" y1="9" x2="548" y2="9" stroke="#1e293b" stroke-width="1.5"/>
  <line x1="40" y1="9" x2="520" y2="9" stroke="url(#dLine)" stroke-width="2" opacity="0.75"/>
  <rect class="sweep" x="0" y="7.5" width="130" height="3" rx="1.5" fill="url(#dBeam)"/>
</svg>
""")

    # -----------------------------------------------------------------------
    # 2. HERO (560 x 268) — Bold wordmark + rotating svc#0 emblem + tagline
    # -----------------------------------------------------------------------
    HH = 268
    save("hero.svg", f"""<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{HH}" viewBox="0 0 {W} {HH}">
  <defs>
    <clipPath id="hClip">
      <path d="M 18 1 L 542 1 Q 559 1 559 18 L 559 {HH} L 1 {HH} L 1 18 Q 1 1 18 1 Z"/>
    </clipPath>
    <linearGradient id="hBg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#050914"/>
      <stop offset="55%" stop-color="#0b132b"/>
      <stop offset="100%" stop-color="#061422"/>
    </linearGradient>
    <radialGradient id="hGlow1" cx="18%" cy="30%" r="54%">
      <stop offset="0%" stop-color="#22d3ee" stop-opacity="0.22"/>
      <stop offset="100%" stop-color="#22d3ee" stop-opacity="0"/>
    </radialGradient>
    <radialGradient id="hGlow2" cx="85%" cy="38%" r="44%">
      <stop offset="0%" stop-color="#818cf8" stop-opacity="0.24"/>
      <stop offset="100%" stop-color="#34d399" stop-opacity="0"/>
    </radialGradient>
    <linearGradient id="titleGrad" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="#e0f2fe">
        <animate attributeName="stop-color" values="#e0f2fe;#22d3ee;#a5b4fc;#e0f2fe" dur="7s" repeatCount="indefinite"/>
      </stop>
      <stop offset="55%" stop-color="#22d3ee">
        <animate attributeName="stop-color" values="#22d3ee;#818cf8;#34d399;#22d3ee" dur="7s" repeatCount="indefinite"/>
      </stop>
      <stop offset="100%" stop-color="#34d399">
        <animate attributeName="stop-color" values="#34d399;#22d3ee;#a5b4fc;#34d399" dur="7s" repeatCount="indefinite"/>
      </stop>
    </linearGradient>
    <linearGradient id="borderGrad" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#22d3ee"/>
      <stop offset="50%" stop-color="#818cf8"/>
      <stop offset="100%" stop-color="#34d399"/>
    </linearGradient>
    <pattern id="hGrid" width="32" height="32" patternUnits="userSpaceOnUse">
      <path d="M 32 0 L 0 0 0 32" fill="none" stroke="#22d3ee" stroke-width="0.6" stroke-opacity="0.07"/>
    </pattern>
    <linearGradient id="hScan" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#22d3ee" stop-opacity="0"/>
      <stop offset="50%" stop-color="#22d3ee" stop-opacity="0.12"/>
      <stop offset="100%" stop-color="#22d3ee" stop-opacity="0"/>
    </linearGradient>
  </defs>
  <style><![CDATA[
    .h-radar {{ animation: hRad 2.4s ease-out infinite; transform-box: fill-box; transform-origin: center; }}
    .h-blink {{ animation: hBlk 1.05s steps(2, start) infinite; }}
    .h-scan {{ animation: hScn 5.4s linear infinite; }}
    .h-rot {{ animation: hRot 22s linear infinite; transform-box: fill-box; transform-origin: center; }}
    .h-rot-rev {{ animation: hRotRev 16s linear infinite; transform-box: fill-box; transform-origin: center; }}
    @keyframes hRad {{ 0% {{ transform: scale(1); opacity: 0.9; }} 100% {{ transform: scale(2.8); opacity: 0; }} }}
    @keyframes hBlk {{ 0%, 49% {{ opacity: 1; }} 50%, 100% {{ opacity: 0; }} }}
    @keyframes hScn {{ 0% {{ transform: translateY(-50px); }} 100% {{ transform: translateY(300px); }} }}
    @keyframes hRot {{ from {{ transform: rotate(0deg); }} to {{ transform: rotate(360deg); }} }}
    @keyframes hRotRev {{ from {{ transform: rotate(360deg); }} to {{ transform: rotate(0deg); }} }}
  ]]></style>

  <g clip-path="url(#hClip)">
    <rect width="{W}" height="{HH}" fill="url(#hBg)"/>
    <rect width="{W}" height="{HH}" fill="url(#hGlow1)"/>
    <rect width="{W}" height="{HH}" fill="url(#hGlow2)"/>
    <rect width="{W}" height="{HH}" fill="url(#hGrid)"/>
    <g class="h-scan"><rect width="{W}" height="38" fill="url(#hScan)"/></g>

    <!-- Rotating ARM64 Emblem -->
    <g transform="translate(466, 108)">
      <circle r="70" fill="url(#hGlow1)" opacity="0.75"/>
      <circle class="h-rot" r="64" fill="none" stroke="#22d3ee" stroke-width="1.2" stroke-dasharray="10 10" opacity="0.48"/>
      <circle class="h-rot-rev" r="50" fill="none" stroke="#818cf8" stroke-width="1.4" stroke-dasharray="18 12" opacity="0.6"/>
      <polygon points="0,-38 33,-19 33,19 0,38 -33,19 -33,-19" fill="#0d1730" stroke="url(#borderGrad)" stroke-width="2.5"/>
      <text y="-2" text-anchor="middle" font-family="{FONT_MONO}" font-size="13.5" font-weight="800" fill="#e0f2fe">svc#0</text>
      <text y="15" text-anchor="middle" font-family="{FONT_MONO}" font-size="9.5" font-weight="700" fill="#34d399" letter-spacing="1">ARM64</text>
      <g class="h-rot">
        <circle cx="64" cy="0" r="4" fill="#22d3ee"/>
        <circle cx="-64" cy="0" r="3.5" fill="#34d399"/>
      </g>
    </g>

    <!-- Eyebrow Pill -->
    <g transform="translate(22, 24)">
      <rect width="346" height="30" rx="15" fill="#0b1326" fill-opacity="0.92" stroke="#22d3ee" stroke-width="1.1" stroke-opacity="0.6"/>
      <circle cx="17" cy="15" r="4.2" fill="#34d399"/>
      <circle class="h-radar" cx="17" cy="15" r="4.2" fill="none" stroke="#34d399" stroke-width="1.3"/>
      <text x="31" y="19.5" font-family="{FONT_MONO}" font-size="11.6" font-weight="700" fill="#e2e8f0">100% NON-ROOT · LINUX 4.14–6.12+</text>
    </g>

    <!-- Huge Wordmark -->
    <text x="22" y="138" font-family="{FONT_SANS}" font-size="78" font-weight="800" fill="url(#titleGrad)" letter-spacing="-1.5">vroot</text>
    <rect x="24" y="148" width="212" height="3" rx="1.5" fill="url(#borderGrad)" opacity="0.72"/>
    <text x="262" y="106" font-family="{FONT_MONO}" font-size="18" font-weight="800" fill="#34d399">{html.escape(ver)}</text>

    <!-- Big Tagline -->
    <text x="22" y="182" font-family="{FONT_SANS}" font-size="21" font-weight="800" fill="#f1f5f9">ARM64 Linux OCI Container Engine</text>
    <text x="22" y="212" font-family="{FONT_MONO}" font-size="13.5" fill="#94a3b8">&gt; NOT a VM · NOT QEMU · NOT PRoot</text>
    <text x="22" y="238" font-family="{FONT_MONO}" font-size="13.5" font-weight="700" fill="#22d3ee">Zero-SIGSYS binary rewriting</text>
    <rect class="h-blink" x="256" y="225" width="8" height="16" rx="1.5" fill="#22d3ee"/>

    <!-- Top HUD corners -->
    <path d="M 12 36 L 12 14 Q 12 10 16 10 L 38 10" fill="none" stroke="#22d3ee" stroke-width="2" stroke-opacity="0.8"/>
    <path d="M 522 10 L 544 10 Q 548 10 548 14 L 548 36" fill="none" stroke="#818cf8" stroke-width="2" stroke-opacity="0.8"/>
  </g>
  <path d="M 1 {HH} L 1 18 Q 1 1 18 1 L 542 1 Q 559 1 559 18 L 559 {HH}" fill="none" stroke="#24304a" stroke-width="1.8"/>
  <path d="M 18 1 L 542 1" fill="none" stroke="url(#borderGrad)" stroke-width="2.6"/>
</svg>
""")

    # -----------------------------------------------------------------------
    # 3. FIVE CLICKABLE NEON BADGES (3 + 2 mobile-first grid)
    # -----------------------------------------------------------------------
    def build_badge(filename: str, key: str, val: str, accent: str, bg: str, w: int = 182, pulse: bool = False, delay: float = 0.0) -> None:
        h = 54
        perim = 2 * (w - 2) + 2 * (h - 2)
        split = int(round(w * 0.44))
        dot = (
            f'<circle cx="15" cy="27" r="4" fill="{accent}"/>'
            f'<circle class="bd-rad" cx="15" cy="27" r="4" fill="none" stroke="{accent}" stroke-width="1.3"/>'
            if pulse else
            f'<circle cx="14" cy="27" r="3.4" fill="{accent}"><animate attributeName="opacity" values="0.45;1;0.45" dur="2.6s" begin="{delay:.2f}s" repeatCount="indefinite"/></circle>'
        )
        save(filename, f"""<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}">
  <defs>
    <linearGradient id="bdBg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#111b33"/>
      <stop offset="100%" stop-color="#091020"/>
    </linearGradient>
    <clipPath id="bdClip"><rect x="1.5" y="1.5" width="{w-3}" height="{h-3}" rx="13"/></clipPath>
  </defs>
  <style><![CDATA[
    .bd-run {{ stroke-dasharray: 64 {perim - 64}; animation: bdRun 4.6s linear {delay:.2f}s infinite; }}
    .bd-rad {{ animation: bdRad 2.2s ease-out infinite; transform-box: fill-box; transform-origin: center; }}
    @keyframes bdRun {{ from {{ stroke-dashoffset: {perim}; }} to {{ stroke-dashoffset: 0; }} }}
    @keyframes bdRad {{ 0% {{ transform: scale(1); opacity: 0.9; }} 100% {{ transform: scale(2.8); opacity: 0; }} }}
  ]]></style>
  <g clip-path="url(#bdClip)">
    <rect x="1.5" y="1.5" width="{w-3}" height="{h-3}" rx="13" fill="url(#bdBg)"/>
    <rect x="1.5" y="1.5" width="{split}" height="{h-3}" fill="{bg}" opacity="0.9"/>
    <line x1="{split + 1.5}" y1="9" x2="{split + 1.5}" y2="{h-9}" stroke="{accent}" stroke-width="1" stroke-opacity="0.5"/>
  </g>
  <rect x="1.5" y="1.5" width="{w-3}" height="{h-3}" rx="13" fill="none" stroke="{accent}" stroke-width="1.3" stroke-opacity="0.6"/>
  <rect class="bd-run" x="1.5" y="1.5" width="{w-3}" height="{h-3}" rx="13" fill="none" stroke="{accent}" stroke-width="2.2" stroke-linecap="round"/>
  {dot}
  <text x="26" y="32" font-family="{FONT_MONO}" font-size="13.5" font-weight="700" fill="#e2e8f0">{html.escape(key)}</text>
  <text x="{split + (w - split) / 2.0:.1f}" y="32" text-anchor="middle" font-family="{FONT_MONO}" font-size="14" font-weight="800" fill="{accent}">{html.escape(val)}</text>
  <text x="{w - 10}" y="17" text-anchor="end" font-family="{FONT_MONO}" font-size="10.5" fill="#94a3b8">↗</text>
</svg>
""")

    build_badge("badge-ci.svg", "CI", "PASSING", "#34d399", "#0b2d28", w=182, pulse=True, delay=0.0)
    build_badge("badge-release.svg", "REL", ver, "#22d3ee", "#0a273e", w=182, delay=0.6)
    build_badge("badge-arch.svg", "ARCH", "ARM64", "#818cf8", "#1d1b46", w=182, delay=1.2)
    build_badge("badge-license.svg", "LICENSE", "MPL-2.0", "#34d399", "#0b2d28", w=274, delay=1.8)
    build_badge("badge-slsa.svg", "SLSA v1", "4/4 OK", "#a78bfa", "#241942", w=274, delay=2.4)

    # -----------------------------------------------------------------------
    # 4. HERO DECK (560 x 318) — Description + 3x2 Metrics + Terminal Top Bar
    # -----------------------------------------------------------------------
    metrics = [
        (ver, "RELEASE", "#22d3ee"),
        (f"vk={vk_n}", "SYSCALLS", "#34d399"),
        ("6/6", "FORTRESS", "#818cf8"),
        (f"{sec_tests_n}+", "SEC TESTS", "#a78bfa"),
        ("152k", "FUZZ RUNS", "#22d3ee"),
        ("4/4", "SLSA v1", "#34d399"),
    ]
    m_svg = []
    for i, (val, lbl, col) in enumerate(metrics):
        mx = 18 + (i % 3) * 178
        my = 114 + (i // 3) * 74
        m_svg.append(f"""
  <g transform="translate({mx}, {my})">
    <rect width="168" height="64" rx="12" fill="#0d152a" stroke="#24314f" stroke-width="1.2"/>
    <rect x="16" y="0" width="136" height="2.8" rx="1.4" fill="{col}" opacity="0.9"/>
    <text x="16" y="31" font-family="{FONT_MONO}" font-size="22" font-weight="800" fill="{col}">{html.escape(val)}</text>
    <text x="16" y="51" font-family="{FONT_MONO}" font-size="11" font-weight="700" fill="#94a3b8" letter-spacing="0.6">{html.escape(lbl)}</text>
    <circle cx="150" cy="32" r="3.8" fill="{col}">
      <animate attributeName="opacity" values="0.35;1;0.35" dur="2.6s" begin="{i*0.35:.2f}s" repeatCount="indefinite"/>
    </circle>
  </g>""")

    HD = 318
    save("hero-deck.svg", f"""<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{HD}" viewBox="0 0 {W} {HD}">
  <defs>
    <linearGradient id="dkBg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#060b18"/>
      <stop offset="100%" stop-color="#061220"/>
    </linearGradient>
    <linearGradient id="dkBar" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="#22d3ee"/>
      <stop offset="50%" stop-color="#818cf8"/>
      <stop offset="100%" stop-color="#34d399"/>
    </linearGradient>
    <pattern id="dkGrid" width="32" height="32" patternUnits="userSpaceOnUse">
      <path d="M 32 0 L 0 0 0 32" fill="none" stroke="#22d3ee" stroke-width="0.6" stroke-opacity="0.06"/>
    </pattern>
  </defs>
  <style><![CDATA[
    .eq1 {{ animation: eqb 1.3s ease-in-out 0.0s infinite; transform-box: fill-box; transform-origin: bottom; }}
    .eq2 {{ animation: eqb 1.3s ease-in-out 0.25s infinite; transform-box: fill-box; transform-origin: bottom; }}
    .eq3 {{ animation: eqb 1.3s ease-in-out 0.5s infinite; transform-box: fill-box; transform-origin: bottom; }}
    .eq4 {{ animation: eqb 1.3s ease-in-out 0.75s infinite; transform-box: fill-box; transform-origin: bottom; }}
    @keyframes eqb {{ 0%, 100% {{ transform: scaleY(0.3); }} 50% {{ transform: scaleY(1); }} }}
  ]]></style>
  <rect x="1" y="0" width="558" height="{HD}" fill="url(#dkBg)"/>
  <rect x="1" y="0" width="558" height="{HD}" fill="url(#dkGrid)"/>
  <line x1="1" y1="0" x2="559" y2="0" stroke="#1e2d4a" stroke-width="1"/>

  <!-- Description Deck -->
  <g transform="translate(18, 16)">
    <rect width="524" height="84" rx="12" fill="#0b1326" stroke="#1e2d4a" stroke-width="1.2"/>
    <rect x="0" y="16" width="4" height="52" rx="2" fill="url(#dkBar)"/>
    <text x="18" y="30" font-family="{FONT_SANS}" font-size="14.5" fill="#e2e8f0">Run <tspan font-weight="800" fill="#22d3ee">ARM64 Linux OCI containers</tspan> on</text>
    <text x="18" y="51" font-family="{FONT_SANS}" font-size="14.2" fill="#cbd5e1">unrooted Android/Termux or Linux —</text>
    <text x="18" y="72" font-family="{FONT_SANS}" font-size="13.8" font-weight="700" fill="#34d399">no root, no Magisk, no namespaces, no VM.</text>
  </g>

  <!-- Huge 3x2 Metrics Grid -->
  {''.join(m_svg)}

  <!-- Terminal Window Top Bar (joins demo-framed.gif flush!) -->
  <g transform="translate(0, 270)">
    <rect x="1" y="0" width="558" height="48" fill="#080e1c"/>
    <line x1="1" y1="0" x2="559" y2="0" stroke="url(#dkBar)" stroke-width="1.6" opacity="0.72"/>
    <line x1="1" y1="47" x2="559" y2="47" stroke="#1e2d4a" stroke-width="1"/>
    <circle cx="24" cy="24" r="5.5" fill="#fb7185"/>
    <circle cx="44" cy="24" r="5.5" fill="#fbbf24"/>
    <circle cx="64" cy="24" r="5.5" fill="#34d399"/>
    <text x="84" y="28.5" font-family="{FONT_MONO}" font-size="13.2" font-weight="700" fill="#f1f5f9">termux@android16</text>
    <text x="220" y="28.5" font-family="{FONT_MONO}" font-size="13.2" fill="#22d3ee">:~$</text>
    <g transform="translate(420, 15)">
      <rect class="eq1" x="0" y="0" width="3.5" height="18" rx="1.5" fill="#22d3ee"/>
      <rect class="eq2" x="7" y="0" width="3.5" height="18" rx="1.5" fill="#818cf8"/>
      <rect class="eq3" x="14" y="0" width="3.5" height="18" rx="1.5" fill="#34d399"/>
      <rect class="eq4" x="21" y="0" width="3.5" height="18" rx="1.5" fill="#22d3ee"/>
    </g>
    <text x="454" y="28.5" font-family="{FONT_MONO}" font-size="12" font-weight="800" fill="#34d399">LIVE DEMO</text>
  </g>
  <line x1="1" y1="0" x2="1" y2="{HD}" stroke="#24304a" stroke-width="1.8"/>
  <line x1="559" y1="0" x2="559" y2="{HD}" stroke="#24304a" stroke-width="1.8"/>
</svg>
""")

    # -----------------------------------------------------------------------
    # 5. DEMO FOOTER (560 x 56)
    # -----------------------------------------------------------------------
    save("demo-footer.svg", f"""<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="56" viewBox="0 0 {W} 56">
  <defs>
    <linearGradient id="dfWave" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="#22d3ee" stop-opacity="0"/>
      <stop offset="25%" stop-color="#22d3ee" stop-opacity="0.9"/>
      <stop offset="50%" stop-color="#818cf8" stop-opacity="1"/>
      <stop offset="75%" stop-color="#34d399" stop-opacity="0.9"/>
      <stop offset="100%" stop-color="#34d399" stop-opacity="0"/>
    </linearGradient>
    <clipPath id="dfClip"><path d="M 1 0 L 559 0 L 559 38 Q 559 55 542 55 L 18 55 Q 1 55 1 38 Z"/></clipPath>
    <clipPath id="dfRail"><rect x="28" y="49" width="504" height="3" rx="1.5"/></clipPath>
  </defs>
  <style><![CDATA[
    .df-beam {{ animation: dfSweep 4.2s ease-in-out infinite; }}
    @keyframes dfSweep {{ 0% {{ transform: translateX(-160px); }} 100% {{ transform: translateX(580px); }} }}
  ]]></style>
  <g clip-path="url(#dfClip)">
    <rect width="{W}" height="56" fill="#080e1c"/>
    <line x1="1" y1="0" x2="559" y2="0" stroke="#1e2d4a" stroke-width="1"/>
    <text x="18" y="23" font-family="{FONT_MONO}" font-size="11.5" font-weight="700" fill="#34d399">REAL CAPTURE · Android 16 Termux (ARM64)</text>
    <text x="18" y="41" font-family="{FONT_MONO}" font-size="10.8" fill="#94a3b8">vrun doctor · nginx:alpine 200 · --sandbox blocks mem</text>
    <rect x="28" y="49" width="504" height="3" rx="1.5" fill="#132038"/>
    <g clip-path="url(#dfRail)">
      <rect class="df-beam" x="0" y="49" width="140" height="3" rx="1.5" fill="url(#dfWave)"/>
    </g>
  </g>
  <path d="M 1 0 L 1 38 Q 1 55 18 55 L 542 55 Q 559 55 559 38 L 559 0" fill="none" stroke="#24304a" stroke-width="1.8"/>
</svg>
""")

    # -----------------------------------------------------------------------
    # 6. ARCHITECTURE.SVG (560 x 512) — 3 Tall Bold Syscall Lanes
    # -----------------------------------------------------------------------
    lanes = [
        ("PRoot (ptrace)", "2× ctx switches", "#fb7185", "#14111f", "#4c2233", "384.1 µs", "svc #0", "CTX #1/2", "Resume", 4.2, "#2a1420"),
        ("--no-rewrite", "pure SIGSYS trap", "#fbbf24", "#171622", "#4b3c1f", "19.57 µs", "svc #0", "SIGSYS", "sigret", 2.5, "#2a2214"),
        ("vroot default", "Zero-SIGSYS · 49.3×", "#22d3ee", "#0d1b30", "#22d3ee", "7.79 µs", "b island", "vkernel", "Return", 1.15, "#0d2a29"),
    ]
    lane_svg = []
    for i, (name, sub, col, bg, stroke, time_txt, b1, b2, b3, dur, b2_bg) in enumerate(lanes):
        ly = 68 + i * 134
        is_best = (i == 2)
        bcol = "#34d399" if is_best else col
        lane_svg.append(f"""
  <g transform="translate(16, {ly})">
    <rect width="528" height="122" rx="13" fill="{bg}" stroke="{stroke}" stroke-width="{"2" if is_best else "1.2"}"/>
    <rect x="0" y="18" width="4.5" height="86" rx="2.25" fill="{col}"/>
    <text x="18" y="34" font-family="{FONT_SANS}" font-size="18.5" font-weight="800" fill="{col}">{html.escape(name)}</text>
    <text x="18" y="54" font-family="{FONT_MONO}" font-size="12" fill="#94a3b8">{html.escape(sub)}</text>
    <text x="510" y="42" text-anchor="end" font-family="{FONT_MONO}" font-size="22" font-weight="800" fill="{bcol}">{html.escape(time_txt)}</text>

    <rect x="18" y="68" width="144" height="40" rx="9" fill="#0b1326" stroke="{col}" stroke-width="1.2" stroke-opacity="0.75"/>
    <text x="90" y="93" text-anchor="middle" font-family="{FONT_MONO}" font-size="13.5" font-weight="700" fill="#e2e8f0">{html.escape(b1)}</text>

    <line x1="162" y1="88" x2="192" y2="88" stroke="{bcol}" stroke-width="2.2" stroke-dasharray="{"none" if is_best else "4 4"}"/>
    <rect x="192" y="68" width="144" height="40" rx="9" fill="{b2_bg}" stroke="{bcol}" stroke-width="1.4"/>
    <text x="264" y="93" text-anchor="middle" font-family="{FONT_MONO}" font-size="13.5" font-weight="800" fill="#f8fafc">{html.escape(b2)}</text>

    <line x1="336" y1="88" x2="366" y2="88" stroke="{bcol}" stroke-width="2.2" stroke-dasharray="{"none" if is_best else "4 4"}"/>
    <rect x="366" y="68" width="144" height="40" rx="9" fill="#0b1326" stroke="{col}" stroke-width="1.2" stroke-opacity="0.75"/>
    <text x="438" y="93" text-anchor="middle" font-family="{FONT_MONO}" font-size="13.5" font-weight="700" fill="#e2e8f0">{html.escape(b3)}</text>

    <circle cx="162" cy="88" r="4.6" fill="{bcol}">
      <animate attributeName="cx" values="162;366" dur="{dur}s" repeatCount="indefinite"/>
    </circle>
  </g>""")

    save("architecture.svg", f"""<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="512" viewBox="0 0 {W} 512">
  <defs>
    <linearGradient id="aBg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#0f172b"/>
      <stop offset="100%" stop-color="#090f1f"/>
    </linearGradient>
    <linearGradient id="aBar" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="#22d3ee"/>
      <stop offset="50%" stop-color="#818cf8"/>
      <stop offset="100%" stop-color="#34d399"/>
    </linearGradient>
  </defs>
  <rect width="{W}" height="512" rx="18" fill="#060a14"/>
  <rect x="6" y="6" width="548" height="500" rx="16" fill="url(#aBg)" stroke="#24304a" stroke-width="1.5"/>
  <rect x="20" y="23" width="5" height="24" rx="2.5" fill="url(#aBar)"/>
  <text x="36" y="42" font-family="{FONT_SANS}" font-size="20" font-weight="800" fill="#f1f5f9">SYSCALL INTERCEPTION</text>
  <text x="538" y="41" text-anchor="end" font-family="{FONT_MONO}" font-size="11.5" fill="#94a3b8">newfstatat</text>
  {''.join(lane_svg)}
  <text x="20" y="489" font-family="{FONT_MONO}" font-size="11.5" fill="#94a3b8"><tspan fill="#a78bfa" font-weight="700">OPT-IN:</tspan> --sandbox · --gpu Vulkan · Mini-CRIU v7</text>
</svg>
""")

    # -----------------------------------------------------------------------
    # 7. SUBSYSTEMS.SVG (560 x 794) — 3 Tall Cards, Vertical Step Stack
    # -----------------------------------------------------------------------
    def sub_card(y: int, title: str, badge: str, accent: str, track: str, steps: list[tuple[str, str]], delay: float = 0.0) -> str:
        rows = []
        for i, (st, sd) in enumerate(steps):
            ry = 62 + i * 56
            rows.append(f"""
      <rect x="16" y="{ry}" width="496" height="44" rx="10" fill="#0a1224" stroke="{accent}" stroke-width="1.1" stroke-opacity="0.5"/>
      <text x="30" y="{ry + 19}" font-family="{FONT_MONO}" font-size="13.8" font-weight="800" fill="#f1f5f9">{html.escape(st)}</text>
      <text x="30" y="{ry + 36}" font-family="{FONT_MONO}" font-size="12" fill="#cbd5e1">{html.escape(sd)}</text>""")
            if i < len(steps) - 1:
                rows.append(f'<line x1="264" y1="{ry+44}" x2="264" y2="{ry+56}" stroke="{accent}" stroke-width="1.8" stroke-opacity="0.78"/>')
                rows.append(
                    f'<circle cx="264" cy="{ry+44}" r="3.4" fill="{accent}">'
                    f'<animate attributeName="cy" values="{ry+44};{ry+56}" dur="1.05s" begin="{delay + i*0.35:.2f}s" repeatCount="indefinite"/>'
                    f'</circle>'
                )
        bw = len(badge) * 8.6 + 24
        return f"""
  <g transform="translate(16, {y})">
    <rect width="528" height="232" rx="14" fill="#0f182e" stroke="#24314f" stroke-width="1.3"/>
    <rect class="sub-laser" style="animation-delay:{delay:.2f}s" width="528" height="232" rx="14" fill="none" stroke="{accent}" stroke-width="2.2" stroke-linecap="round"/>
    <rect x="20" y="0" width="488" height="3" rx="1.5" fill="{accent}" opacity="0.92"/>
    <text x="18" y="37" font-family="{FONT_SANS}" font-size="20" font-weight="800" fill="#f1f5f9">{html.escape(title)}</text>
    <rect x="{528 - bw - 16:.1f}" y="16" width="{bw:.1f}" height="28" rx="14" fill="{track}" stroke="{accent}" stroke-width="1.1"/>
    <text x="{528 - bw/2 - 16:.1f}" y="34.5" text-anchor="middle" font-family="{FONT_MONO}" font-size="11.2" font-weight="800" fill="{accent}">{html.escape(badge)}</text>
    {''.join(rows)}
  </g>"""

    save("subsystems.svg", f"""<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="794" viewBox="0 0 {W} 794">
  <defs>
    <linearGradient id="sbBg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#0f172b"/>
      <stop offset="100%" stop-color="#090f1f"/>
    </linearGradient>
    <linearGradient id="sbBar" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="#34d399"/>
      <stop offset="50%" stop-color="#a78bfa"/>
      <stop offset="100%" stop-color="#22d3ee"/>
    </linearGradient>
  </defs>
  <style><![CDATA[
    .sub-laser {{ stroke-dasharray: 160 1360; animation: sRun 7s linear infinite; }}
    @keyframes sRun {{ from {{ stroke-dashoffset: 1520; }} to {{ stroke-dashoffset: 0; }} }}
  ]]></style>
  <rect width="{W}" height="794" rx="18" fill="#060a14"/>
  <rect x="6" y="6" width="548" height="782" rx="16" fill="url(#sbBg)" stroke="#24304a" stroke-width="1.5"/>
  <rect x="20" y="23" width="5" height="24" rx="2.5" fill="url(#sbBar)"/>
  <text x="36" y="42" font-family="{FONT_SANS}" font-size="20" font-weight="800" fill="#f1f5f9">EXPERIMENTAL SUBSYSTEMS</text>
  {sub_card(66, "--sandbox Supervisor", "OPT-IN", "#34d399", "#0c2d29", [
      ("1. Guest Process (cBPF)", f"AUDIT_ARCH_AARCH64 · {deny_n} hard-denies"),
      ("2. Out-of-process Supervisor", "USER_NOTIF (5.9+) · ptrace <5.9"),
      ("3. Hardened Host Mediation", "O_NOFOLLOW · ADDFD · --no-net"),
  ], 0.0)}
  {sub_card(308, "Mini-CRIU v7 + vwake", "PREVIEW", "#a78bfa", "#221a3d", [
      ("1. Freeze Process / MTREE", "vtid · <=16 procs · socketpair"),
      ("2. Sign .vckpt v7 Store", "HMAC-SHA256 · --parent deltas"),
      ("3. TCP Hold & Auto-Wake", "18 KB C vwake · ~560 kB idle"),
  ], 1.2)}
  {sub_card(550, "--gpu Vulkan Compute", "ZERO-LIBC", "#22d3ee", "#0c263e", [
      ("1. libvulkan_vroot.so", "57 KB · 0 DT_NEEDED · 0 U syms"),
      ("2. /run/vgpu.sock + Token", "0600 socket · VRAM quotas"),
      ("3. vgpud DMA-BUF Copy", "Adreno Turnip · Mali-G52/G57"),
  ], 2.4)}
</svg>
""")

    # -----------------------------------------------------------------------
    # 8. MATURITY.SVG (560 x 736) — Core vs Experimental
    # -----------------------------------------------------------------------
    def mat_band(y: int, title: str, badge: str, accent: str, track: str, items: list[tuple[str, str]], delay: float = 0.0) -> str:
        rows = []
        for i, (k, v) in enumerate(items):
            ry = 68 + i * 64
            rows.append(f"""
    <g transform="translate(16, {ry})">
      <rect width="496" height="54" rx="11" fill="#0a1224" stroke="{accent}" stroke-width="1.1" stroke-opacity="0.48"/>
      <circle cx="17" cy="27" r="4.2" fill="{accent}">
        <animate attributeName="opacity" values="0.45;1;0.45" dur="2.6s" begin="{delay + i*0.3:.2f}s" repeatCount="indefinite"/>
      </circle>
      <text x="32" y="23" font-family="{FONT_SANS}" font-size="16.5" font-weight="800" fill="#f1f5f9">{html.escape(k)}</text>
      <text x="32" y="43" font-family="{FONT_MONO}" font-size="12.5" fill="#cbd5e1">{html.escape(v)}</text>
    </g>""")
        bw = len(badge) * 8.4 + 24
        return f"""
  <g transform="translate(16, {y})">
    <rect width="528" height="340" rx="15" fill="#0f182e" stroke="#24314f" stroke-width="1.4"/>
    <rect class="mat-laser" style="animation-delay:{delay:.2f}s" width="528" height="340" rx="15" fill="none" stroke="{accent}" stroke-width="2.3" stroke-linecap="round"/>
    <rect x="20" y="0" width="488" height="3.2" rx="1.6" fill="{accent}" opacity="0.92"/>
    <text x="18" y="38" font-family="{FONT_SANS}" font-size="21" font-weight="800" fill="#f1f5f9">{html.escape(title)}</text>
    <rect x="{528 - bw - 16:.1f}" y="16" width="{bw:.1f}" height="28" rx="14" fill="{track}" stroke="{accent}" stroke-width="1.1"/>
    <text x="{528 - bw/2 - 16:.1f}" y="34.5" text-anchor="middle" font-family="{FONT_MONO}" font-size="11.2" font-weight="800" fill="{accent}">{html.escape(badge)}</text>
    <line x1="16" y1="54" x2="512" y2="54" stroke="#1e2d4a" stroke-width="1.2"/>
    {''.join(rows)}
  </g>"""

    save("maturity.svg", f"""<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="736" viewBox="0 0 {W} 736">
  <defs>
    <linearGradient id="mtBg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#0f172b"/>
      <stop offset="100%" stop-color="#090f1f"/>
    </linearGradient>
  </defs>
  <style><![CDATA[
    .mat-laser {{ stroke-dasharray: 180 1556; animation: mRun 8s linear infinite; }}
    @keyframes mRun {{ from {{ stroke-dashoffset: 1736; }} to {{ stroke-dashoffset: 0; }} }}
  ]]></style>
  <rect width="{W}" height="736" rx="18" fill="#060a14"/>
  <rect x="6" y="6" width="548" height="724" rx="16" fill="url(#mtBg)" stroke="#24304a" stroke-width="1.5"/>
  {mat_band(20, "Core Stable", f"vk={vk_n} · v3", "#34d399", "#0c2d29", [
      ("ELF Loader & vkernel", "4K / 16K / 64K · strict x8 guard"),
      ("Userspace OverlayFS", "virtual chown/chmod · .vroot_hl"),
      ("Runtime Primitives", "seccomp VM · /proc PID 1 · limits"),
      ("OCI & Docker Daemon", "pull · build · compose · vrootd"),
  ], 0.0)}
  {mat_band(376, "Experimental / Opt-In", "tech preview", "#a78bfa", "#221a3d", [
      ("Out-of-process Sandbox", "USER_NOTIF / ptrace · --no-net"),
      ("Zero-SIGSYS Rewriter", "Gate 6 ABI · --anon-exec"),
      ("Mini-CRIU v7 & vwake", "HMAC .vckpt · vtid · MTREE"),
      ("Vulkan Compute ICD", "0 DT_NEEDED · DMA-BUF · VRAM"),
  ], 2.0)}
</svg>
""")

    # -----------------------------------------------------------------------
    # 9. COMPARE.SVG (560 x 518) — vroot vs PRoot vs Docker
    # -----------------------------------------------------------------------
    comp_rows = [
        ("Non-Root Android", "✓ Yes", "#34d399", "✓ Yes", "#34d399", "× Root", "#fb7185"),
        ("Syscalls", "Rewriter", "#22d3ee", "ptrace", "#fbbf24", "Native", "#94a3b8"),
        ("OCI & Compose", "✓ Built-in", "#34d399", "× Tars", "#fb7185", "✓ Yes", "#34d399"),
        ("Sandbox Mode", "✓ Opt-in", "#22d3ee", "× None", "#fb7185", "✓ NS", "#34d399"),
        ("CRIU / Wake / GPU", "◐ v7+ICD", "#a78bfa", "× None", "#fb7185", "Root", "#94a3b8"),
    ]
    cr = []
    for i, (cap, vt, vc, pt, pc, dt, dc) in enumerate(comp_rows):
        ry = 122 + i * 74
        bg = "#0c1428" if i % 2 == 0 else "#0a1122"
        cr.append(f"""
  <g transform="translate(16, {ry})">
    <rect width="528" height="62" rx="11" fill="{bg}" stroke="#1b2844" stroke-width="1.2"/>
    <rect x="190" y="1" width="134" height="60" rx="10" fill="#0d2239" opacity="0.75"/>
    <text x="16" y="36.5" font-family="{FONT_SANS}" font-size="15.5" font-weight="800" fill="#f1f5f9">{html.escape(cap)}</text>
    <text x="257" y="36.5" text-anchor="middle" font-family="{FONT_MONO}" font-size="14.2" font-weight="800" fill="{vc}">{html.escape(vt)}</text>
    <text x="376" y="36.5" text-anchor="middle" font-family="{FONT_MONO}" font-size="13.8" fill="{pc}">{html.escape(pt)}</text>
    <text x="476" y="36.5" text-anchor="middle" font-family="{FONT_MONO}" font-size="13.8" fill="{dc}">{html.escape(dt)}</text>
  </g>""")

    save("compare.svg", f"""<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="518" viewBox="0 0 {W} 518">
  <defs>
    <linearGradient id="cpBg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#0f172b"/>
      <stop offset="100%" stop-color="#090f1f"/>
    </linearGradient>
    <linearGradient id="cpBar" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="#22d3ee"/>
      <stop offset="50%" stop-color="#818cf8"/>
      <stop offset="100%" stop-color="#34d399"/>
    </linearGradient>
  </defs>
  <rect width="{W}" height="518" rx="18" fill="#060a14"/>
  <rect x="6" y="6" width="548" height="506" rx="16" fill="url(#cpBg)" stroke="#24304a" stroke-width="1.5"/>
  <rect x="20" y="23" width="5" height="24" rx="2.5" fill="url(#cpBar)"/>
  <text x="36" y="42" font-family="{FONT_SANS}" font-size="20" font-weight="800" fill="#f1f5f9">vroot vs PRoot vs Docker</text>

  <text x="32" y="96" font-family="{FONT_MONO}" font-size="12.5" font-weight="700" fill="#64748b">FEATURE</text>
  <text x="273" y="96" text-anchor="middle" font-family="{FONT_MONO}" font-size="15.5" font-weight="800" fill="#22d3ee">vroot</text>
  <text x="392" y="96" text-anchor="middle" font-family="{FONT_MONO}" font-size="13.5" font-weight="700" fill="#94a3b8">PRoot</text>
  <text x="492" y="96" text-anchor="middle" font-family="{FONT_MONO}" font-size="13.5" font-weight="700" fill="#94a3b8">Docker</text>

  {''.join(cr)}
  <rect x="206" y="68" width="134" height="424" rx="12" fill="none" stroke="#22d3ee" stroke-width="2.2" stroke-opacity="0.8"/>
  <rect x="226" y="68" width="94" height="3.2" rx="1.6" fill="#22d3ee"/>
</svg>
""")

    # -----------------------------------------------------------------------
    # 10. MODES.SVG (560 x 542) — 4 Tall Bold Mode Cards
    # -----------------------------------------------------------------------
    modes = [
        ("Fast Mode", "default · trusted dev", 20, 96, "#38bdf8", "1.08–1.13×", "ARCH guard only"),
        ("--hardened", "no FS isolation", 52, 92, "#818cf8", "~1.1×", f"{deny_n} kernel denies"),
        ("--sandbox", "USER_NOTIF / ptrace", 84, 48, "#34d399", "~18.3× stat", f"{deny_n} denies + ADDFD"),
        ("--sandbox-strict", "default-deny cBPF", 96, 44, "#a78bfa", "~18.9× stat", f"{strict_allow_n} allow + {notif_n} med"),
    ]
    mr = []
    for i, (mname, msub, iso_pct, spd_pct, col, spd_txt, iso_txt) in enumerate(modes):
        my = 68 + i * 116
        iw = int(round(270 * iso_pct / 100.0))
        sw = int(round(270 * spd_pct / 100.0))
        dly = i * 0.14
        mr.append(f"""
  <g transform="translate(16, {my})">
    <rect width="528" height="104" rx="13" fill="#0e172c" stroke="#1f2d4a" stroke-width="1.2"/>
    <rect x="0" y="16" width="4.5" height="72" rx="2.25" fill="{col}"/>
    <text x="18" y="30" font-family="{FONT_MONO}" font-size="16.5" font-weight="800" fill="{col}">{html.escape(mname)}</text>
    <text x="510" y="29" text-anchor="end" font-family="{FONT_MONO}" font-size="11.5" fill="#94a3b8">{html.escape(msub)}</text>

    <text x="18" y="59" font-family="{FONT_MONO}" font-size="11" font-weight="700" fill="#64748b">ISOLATION</text>
    <rect x="104" y="49" width="270" height="12" rx="6" fill="#18243e"/>
    <rect x="104" y="49" width="{iw}" height="12" rx="6" fill="{col}">
      <animate attributeName="width" from="0" to="{iw}" dur="1.1s" begin="{dly:.2f}s" fill="freeze"/>
    </rect>
    <text x="510" y="59" text-anchor="end" font-family="{FONT_MONO}" font-size="11" font-weight="700" fill="#cbd5e1">{html.escape(iso_txt)}</text>

    <text x="18" y="87" font-family="{FONT_MONO}" font-size="11" font-weight="700" fill="#64748b">SPEED</text>
    <rect x="104" y="77" width="270" height="12" rx="6" fill="#18243e"/>
    <rect x="104" y="77" width="{sw}" height="12" rx="6" fill="#22d3ee">
      <animate attributeName="width" from="0" to="{sw}" dur="1.1s" begin="{dly+0.1:.2f}s" fill="freeze"/>
    </rect>
    <text x="510" y="87" text-anchor="end" font-family="{FONT_MONO}" font-size="12" font-weight="800" fill="#22d3ee">{html.escape(spd_txt)}</text>
  </g>""")

    save("modes.svg", f"""<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="542" viewBox="0 0 {W} 542">
  <defs>
    <linearGradient id="mdBg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#0f172b"/>
      <stop offset="100%" stop-color="#090f1f"/>
    </linearGradient>
    <linearGradient id="mdBar" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="#38bdf8"/>
      <stop offset="50%" stop-color="#34d399"/>
      <stop offset="100%" stop-color="#a78bfa"/>
    </linearGradient>
  </defs>
  <rect width="{W}" height="542" rx="18" fill="#060a14"/>
  <rect x="6" y="6" width="548" height="530" rx="16" fill="url(#mdBg)" stroke="#24304a" stroke-width="1.5"/>
  <rect x="20" y="23" width="5" height="24" rx="2.5" fill="url(#mdBar)"/>
  <text x="36" y="42" font-family="{FONT_SANS}" font-size="20" font-weight="800" fill="#f1f5f9">EXECUTION MODES</text>
  <text x="538" y="41" text-anchor="end" font-family="{FONT_MONO}" font-size="11.2" fill="#94a3b8">best-effort</text>
  {''.join(mr)}
</svg>
""")

    # -----------------------------------------------------------------------
    # 11. BENCHMARKS.SVG (560 x 542) — Log10 Bars
    # -----------------------------------------------------------------------
    def log_w(ns: float, max_w: int = 348) -> int:
        lo, hi = 2.0, 6.0
        val = max(lo, min(hi, math.log10(max(1.0, ns))))
        return max(12, int(round((val - lo) / (hi - lo) * max_w)))

    groups = [
        ("getuid()", "userspace remap", [
            ("vroot (RW)", 143, "143 ns", "#34d399"),
            ("Native", 513, "513 ns", "#818cf8"),
            ("SIGSYS", 13427, "13.4 µs", "#fbbf24"),
            ("PRoot", 292400, "292.4 µs", "#fb7185"),
        ]),
        ("newfstatat", "49.3× vs PRoot", [
            ("Native", 6860, "6.86 µs", "#818cf8"),
            ("vroot (RW)", 7790, "7.79 µs", "#22d3ee"),
            ("SIGSYS", 19570, "19.57 µs", "#fbbf24"),
            ("PRoot", 384100, "384.1 µs", "#fb7185"),
        ]),
    ]
    ax_x0, max_w = 132, 396
    ticks = [(100, "100ns"), (1000, "1µs"), (10000, "10µs"), (100000, "100µs"), (1000000, "1ms")]
    tick_svg = []
    for ns, lbl in ticks:
        tx = ax_x0 if ns == 100 else ax_x0 + log_w(ns, max_w)
        tick_svg.append(f'<line x1="{tx}" y1="74" x2="{tx}" y2="492" stroke="#1e2a45" stroke-width="1" stroke-dasharray="3 5"/>')
        tick_svg.append(f'<text x="{tx}" y="514" text-anchor="middle" font-family="{FONT_MONO}" font-size="11.2" fill="#94a3b8">{lbl}</text>')

    br = []
    yc = 76
    for gi, (gt, gs, items) in enumerate(groups):
        br.append(f'<text x="20" y="{yc + 18}" font-family="{FONT_MONO}" font-size="18.5" font-weight="800" fill="#f1f5f9">{html.escape(gt)}</text>')
        br.append(f'<text x="538" y="{yc + 17}" text-anchor="end" font-family="{FONT_MONO}" font-size="12" font-weight="700" fill="#34d399">{html.escape(gs)}</text>')
        for i, (lbl, ns, txt, col) in enumerate(items):
            ry = yc + 34 + i * 38
            bw = log_w(ns, max_w)
            dly = gi * 0.2 + i * 0.08
            br.append(f'<text x="{ax_x0 - 10}" y="{ry + 19}" text-anchor="end" font-family="{FONT_SANS}" font-size="13.8" font-weight="700" fill="#e2e8f0">{html.escape(lbl)}</text>')
            br.append(f'<rect x="{ax_x0}" y="{ry + 3}" width="{max_w}" height="23" rx="11.5" fill="#152038"/>')
            br.append(
                f'<rect x="{ax_x0}" y="{ry + 3}" width="{bw}" height="23" rx="11.5" fill="{col}">'
                f'<animate attributeName="width" from="0" to="{bw}" dur="1.1s" begin="{dly:.2f}s" fill="freeze"/>'
                f'</rect>'
            )
            if bw > max_w - 98:
                br.append(f'<text x="{ax_x0 + bw - 10}" y="{ry + 19.5}" text-anchor="end" font-family="{FONT_MONO}" font-size="12.8" font-weight="800" fill="#060a14">{html.escape(txt)}</text>')
            else:
                br.append(f'<text x="{ax_x0 + bw + 10}" y="{ry + 19.5}" font-family="{FONT_MONO}" font-size="13.2" font-weight="800" fill="{col}">{html.escape(txt)}</text>')
        if gi == 0:
            br.append(f'<line x1="18" y1="{yc + 194}" x2="542" y2="{yc + 194}" stroke="#1c2740" stroke-width="1.3"/>')
        yc += 210

    save("benchmarks.svg", f"""<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="566" viewBox="0 0 {W} 566">
  <defs>
    <linearGradient id="bBg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#0f172b"/>
      <stop offset="100%" stop-color="#090f1f"/>
    </linearGradient>
    <linearGradient id="bBar" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="#34d399"/>
      <stop offset="100%" stop-color="#22d3ee"/>
    </linearGradient>
  </defs>
  <rect width="{W}" height="566" rx="18" fill="#060a14"/>
  <rect x="6" y="6" width="548" height="554" rx="16" fill="url(#bBg)" stroke="#24304a" stroke-width="1.5"/>
  <rect x="20" y="23" width="5" height="24" rx="2.5" fill="url(#bBar)"/>
  <text x="36" y="42" font-family="{FONT_SANS}" font-size="20" font-weight="800" fill="#f1f5f9">PINNED BENCHMARKS</text>
  <text x="538" y="41" text-anchor="end" font-family="{FONT_MONO}" font-size="11.5" font-weight="700" fill="#34d399">log10 · 5-run</text>
  {''.join(tick_svg)}
  {''.join(br)}
  <text x="20" y="544" font-family="{FONT_MONO}" font-size="11.2" fill="#94a3b8"><tspan fill="#34d399" font-weight="700">← lower is better</tspan> · pinned taskset -c 4-7 @ 2.40 GHz</text>
</svg>
""")

    # -----------------------------------------------------------------------
    # 12. MATRIX.SVG (560 x 794) — Hardware & Workload Board
    # -----------------------------------------------------------------------
    devices = [
        ("Android 16 · Helio G100", "6.12.58", "Mali-G57 · DMA-BUF 7.25 GF/s", "#34d399"),
        ("Android 16 · CPH2631", "5.15.197", "Adreno 610 · 6/6 Gates · 152k", "#22d3ee"),
        ("Android 14 · 2409BRN2CY", "5.10.209", "Mali-G52 · 2-step ADDFD", "#818cf8"),
        ("Android 13 · 2201116TG", "4.19.191", "Mali-G57 · ptrace sandbox", "#a78bfa"),
        ("Android 13 · Redmi 10", "4.14.186", "Mali-G52 · Fast Mode v4.0", "#fbbf24"),
    ]
    dr = []
    for i, (dn, kn, nt, col) in enumerate(devices):
        dy = 96 + i * 62
        dr.append(f"""
  <g transform="translate(16, {dy})">
    <rect width="528" height="53" rx="11" fill="#0d162b" stroke="#1e2d4a" stroke-width="1.1"/>
    <circle cx="16" cy="26.5" r="4.2" fill="{col}">
      <animate attributeName="opacity" values="0.45;1;0.45" dur="2.6s" begin="{i*0.3:.2f}s" repeatCount="indefinite"/>
    </circle>
    <text x="30" y="23" font-family="{FONT_SANS}" font-size="15.2" font-weight="800" fill="#f1f5f9">{html.escape(dn)}</text>
    <rect x="424" y="13" width="88" height="26" rx="13" fill="#081020" stroke="{col}" stroke-width="1.1"/>
    <text x="468" y="30" text-anchor="middle" font-family="{FONT_MONO}" font-size="11.8" font-weight="800" fill="{col}">{html.escape(kn)}</text>
    <text x="30" y="43" font-family="{FONT_MONO}" font-size="11.8" fill="#cbd5e1">{html.escape(nt)}</text>
  </g>""")

    ci_chips = [
        ("Ubuntu 24.04", "#34d399"), ("Debian 12", "#22d3ee"),
        ("Alpine 3.21", "#38bdf8"), ("QEMU 16K 6.12", "#a78bfa"),
        ("QEMU 64K 6.8", "#818cf8"), ("QEMU 5.4/4.19", "#fbbf24"),
    ]
    cc = []
    for i, (lbl, col) in enumerate(ci_chips):
        cx = 16 + (i % 2) * 268
        cy = 448 + (i // 2) * 44
        cc.append(f"""
  <g transform="translate({cx}, {cy})">
    <rect width="260" height="36" rx="10" fill="#0d162b" stroke="{col}" stroke-width="1.1" stroke-opacity="0.65"/>
    <circle cx="15" cy="18" r="3.6" fill="{col}"/>
    <text x="28" y="22.5" font-family="{FONT_MONO}" font-size="12.8" font-weight="700" fill="#e2e8f0">{html.escape(lbl)}</text>
    <text x="246" y="22.5" text-anchor="end" font-family="{FONT_MONO}" font-size="11.2" font-weight="800" fill="{col}">PASS</text>
  </g>""")

    workloads = [
        "alpine", "debian", "ubuntu", "nginx", "postgres:16",
        "redis", "node:26", "python:3.14", "golang", "traefik:v3.2",
        "Termux:X11", "llama.cpp", "PaperMC 1.21",
    ]
    w_svg = []
    wx, wy = 16.0, 622.0
    for lbl in workloads:
        cw = len(lbl) * 8.6 + 24
        if wx + cw > 544:
            wx = 16.0
            wy += 39.0
        w_svg.append(
            f'<rect x="{wx:.1f}" y="{wy:.1f}" width="{cw:.1f}" height="31" rx="15.5" fill="#101c36" stroke="#2c416b" stroke-width="1.1"/>'
            f'<text x="{wx + cw/2:.1f}" y="{wy + 20.5:.1f}" text-anchor="middle" font-family="{FONT_MONO}" font-size="12.5" font-weight="700" fill="#e2e8f0">{html.escape(lbl)}</text>'
        )
        wx += cw + 8

    save("matrix.svg", f"""<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="794" viewBox="0 0 {W} 794">
  <defs>
    <linearGradient id="mxBg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#0f172b"/>
      <stop offset="100%" stop-color="#090f1f"/>
    </linearGradient>
    <linearGradient id="mxBar" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="#22d3ee"/>
      <stop offset="50%" stop-color="#34d399"/>
      <stop offset="100%" stop-color="#fbbf24"/>
    </linearGradient>
  </defs>
  <rect width="{W}" height="794" rx="18" fill="#060a14"/>
  <rect x="6" y="6" width="548" height="782" rx="16" fill="url(#mxBg)" stroke="#24304a" stroke-width="1.5"/>
  <rect x="20" y="23" width="5" height="24" rx="2.5" fill="url(#mxBar)"/>
  <text x="36" y="42" font-family="{FONT_SANS}" font-size="20" font-weight="800" fill="#f1f5f9">HARDWARE &amp; WORKLOADS</text>

  <text x="20" y="80" font-family="{FONT_MONO}" font-size="12.2" font-weight="700" fill="#94a3b8" letter-spacing="0.6">5 PHYSICAL ANDROID ARM64 DEVICES</text>
  {''.join(dr)}

  <line x1="16" y1="418" x2="544" y2="418" stroke="#1e2d4a" stroke-width="1.2"/>
  <text x="20" y="438" font-family="{FONT_MONO}" font-size="12" font-weight="700" fill="#94a3b8" letter-spacing="0.6">CI &amp; QEMU MATRIX</text>
  {''.join(cc)}

  <line x1="16" y1="590" x2="544" y2="590" stroke="#1e2d4a" stroke-width="1.2"/>
  <text x="20" y="611" font-family="{FONT_MONO}" font-size="12" font-weight="700" fill="#94a3b8" letter-spacing="0.6">VERIFIED WORKLOADS</text>
  {''.join(w_svg)}

  <text x="20" y="771" font-family="{FONT_MONO}" font-size="11.2" fill="#94a3b8">Adreno 610 · Mali-G52 · Mali-G57  |  ARM64 only</text>
</svg>
""")

    # -----------------------------------------------------------------------
    # 13. DOCS HEADER + 8 FULL-WIDTH DOC CARDS (560 x 102 each)
    # -----------------------------------------------------------------------
    save("docs-header.svg", f"""<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="64" viewBox="0 0 {W} 64">
  <defs>
    <linearGradient id="dhBar" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="#22d3ee"/>
      <stop offset="50%" stop-color="#818cf8"/>
      <stop offset="100%" stop-color="#34d399"/>
    </linearGradient>
    <linearGradient id="dhBg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#11192e"/>
      <stop offset="100%" stop-color="#0b1020"/>
    </linearGradient>
  </defs>
  <rect x="6" y="4" width="548" height="56" rx="14" fill="url(#dhBg)" stroke="#24304a" stroke-width="1.5"/>
  <rect x="22" y="19" width="5" height="26" rx="2.5" fill="url(#dhBar)"/>
  <text x="38" y="38" font-family="{FONT_SANS}" font-size="20" font-weight="800" fill="#f1f5f9">DOCUMENTATION</text>
  <text x="536" y="37" text-anchor="end" font-family="{FONT_MONO}" font-size="12" font-weight="800" fill="#34d399">8 GUIDES · TAP ↗</text>
</svg>
""")

    doc_specs = [
        ("doc-arch.svg", "INTERNALS", "ARCHITECTURE.md", "ARM64 ABI · rewriter · vmeta v3 · CRIU v7", "#22d3ee", "#0c253e", 0.0),
        ("doc-syscalls.svg", "GENERATED", "SYSCALL_COVERAGE.md", f"Live tables (vk={vk_n} · {union_n} unique)", "#34d399", "#0b2d28", 0.4),
        ("doc-compat.svg", "MATRIX", "Compatibility & Bench", "COMPATIBILITY_AND_BENCHMARKS.md · 5 devices", "#818cf8", "#1d1b46", 0.8),
        ("doc-pocket.svg", "RECIPES", "POCKET_SERVER.md", "Compose · AI vwake · savepoint · vswarm", "#a78bfa", "#241942", 1.2),
        ("doc-hotpath.svg", "PERF", "Hotpath Experiments", "HOTPATH_WORKLOAD_EXPERIMENTS.md · E1–E4", "#fbbf24", "#2f2410", 0.2),
        ("doc-roadmap.svg", "PLAN", "ROADMAP.md", f"{ver} done · v4.5.0 R&D backlog", "#38bdf8", "#0c2a44", 0.6),
        ("doc-security.svg", "THREAT", "SECURITY.md", "6 Fortress Gates · --no-net · --gpu", "#fb7185", "#341421", 1.0),
        ("doc-contrib.svg", "COMMUNITY", "CONTRIBUTING.md", "Dev setup · PR guide · docs-check", "#34d399", "#0b2d28", 1.4),
    ]
    for fn, tag, title, line1, acc, trk, dly in doc_specs:
        dh = 102
        perim = 2 * (W - 4) + 2 * (dh - 4)
        tw = len(tag) * 7.8 + 22
        save(fn, f"""<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{dh}" viewBox="0 0 {W} {dh}">
  <defs>
    <linearGradient id="dcBg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#121c34"/>
      <stop offset="100%" stop-color="#091020"/>
    </linearGradient>
  </defs>
  <style><![CDATA[
    .dc-run {{ stroke-dasharray: 120 {perim - 120}; animation: dcRun 5.6s linear {dly:.2f}s infinite; }}
    @keyframes dcRun {{ from {{ stroke-dashoffset: {perim}; }} to {{ stroke-dashoffset: 0; }} }}
  ]]></style>
  <rect x="2" y="2" width="{W-4}" height="{dh-4}" rx="15" fill="url(#dcBg)" stroke="#24314f" stroke-width="1.5"/>
  <rect class="dc-run" x="2" y="2" width="{W-4}" height="{dh-4}" rx="15" fill="none" stroke="{acc}" stroke-width="2.5" stroke-linecap="round"/>
  <rect x="2" y="20" width="5" height="62" rx="2.5" fill="{acc}" opacity="0.94"/>

  <rect x="20" y="14" width="{tw:.1f}" height="22" rx="11" fill="{trk}" stroke="{acc}" stroke-width="1"/>
  <text x="{20 + tw/2:.1f}" y="29" text-anchor="middle" font-family="{FONT_MONO}" font-size="10.2" font-weight="800" fill="{acc}">{html.escape(tag)}</text>
  <text x="536" y="31" text-anchor="end" font-family="{FONT_MONO}" font-size="13" font-weight="800" fill="{acc}">OPEN ↗</text>

  <text x="20" y="61" font-family="{FONT_SANS}" font-size="22" font-weight="800" fill="#f1f5f9">{html.escape(title)}</text>
  <text x="20" y="84" font-family="{FONT_MONO}" font-size="13" fill="#cbd5e1">{html.escape(line1)}</text>
</svg>
""")

    # -----------------------------------------------------------------------
    # 14. FOOTER BANNER (560 x 88) — Closing Neon Deck
    # -----------------------------------------------------------------------
    save("footer.svg", f"""<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="88" viewBox="0 0 {W} 88">
  <defs>
    <linearGradient id="ftBg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#050914"/>
      <stop offset="55%" stop-color="#0b132b"/>
      <stop offset="100%" stop-color="#061422"/>
    </linearGradient>
    <linearGradient id="ftBar" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="#22d3ee"/>
      <stop offset="50%" stop-color="#818cf8"/>
      <stop offset="100%" stop-color="#34d399"/>
    </linearGradient>
    <clipPath id="ftClip"><rect x="1" y="1" width="558" height="86" rx="16"/></clipPath>
    <pattern id="ftGrid" width="28" height="28" patternUnits="userSpaceOnUse">
      <path d="M 28 0 L 0 0 0 28" fill="none" stroke="#22d3ee" stroke-width="0.5" stroke-opacity="0.06"/>
    </pattern>
  </defs>
  <style><![CDATA[
    .ft-pulse {{ animation: ftPls 2.8s ease-in-out infinite; }}
    @keyframes ftPls {{ 0%, 100% {{ opacity: 0.45; }} 50% {{ opacity: 1; }} }}
  ]]></style>
  <g clip-path="url(#ftClip)">
    <rect width="{W}" height="88" fill="url(#ftBg)"/>
    <rect width="{W}" height="88" fill="url(#ftGrid)"/>
    <rect x="20" y="1" width="520" height="2.6" rx="1.3" fill="url(#ftBar)" opacity="0.9"/>
    <circle class="ft-pulse" cx="26" cy="36" r="4.2" fill="#34d399"/>
    <text x="39" y="41" font-family="{FONT_SANS}" font-size="16" font-weight="800" fill="#f1f5f9">vroot <tspan font-family="{FONT_MONO}" font-size="13.5" fill="#22d3ee">{html.escape(ver)}</tspan></text>
    <text x="536" y="40" text-anchor="end" font-family="{FONT_MONO}" font-size="11.2" font-weight="700" fill="#34d399">MPL-2.0 · ARM64</text>
    <text x="22" y="65" font-family="{FONT_MONO}" font-size="11.5" fill="#94a3b8">Built for unrooted Android &amp; Linux · PRs &amp; device reports welcome</text>
  </g>
  <rect x="1" y="1" width="558" height="86" rx="16" fill="none" stroke="#24304a" stroke-width="1.6"/>
</svg>
""")

    # -----------------------------------------------------------------------
    # 15. SOCIAL PREVIEW / OPENGRAPH (1280 x 640) — DUCKONTAINER x vroot neon
    # -----------------------------------------------------------------------
    og_chips = [
        (f"vk={vk_n}", "SYSCALLS", "#34d399"),
        ("6/6", "FORTRESS", "#818cf8"),
        (f"{sec_tests_n}+", "SEC TESTS", "#a78bfa"),
        ("4/4", "SLSA v1", "#22d3ee"),
    ]
    og_c_svg = []
    for i, (val, lbl, col) in enumerate(og_chips):
        cx = 236 + i * 204
        og_c_svg.append(f"""
  <g transform="translate({cx}, 442)">
    <rect width="186" height="72" rx="14" fill="#0d152a" fill-opacity="0.92" stroke="#263659" stroke-width="1.5"/>
    <rect x="20" y="0" width="146" height="3" rx="1.5" fill="{col}" opacity="0.95"/>
    <text x="93" y="36" text-anchor="middle" font-family="{FONT_MONO}" font-size="25" font-weight="800" fill="{col}">{html.escape(val)}</text>
    <text x="93" y="57" text-anchor="middle" font-family="{FONT_MONO}" font-size="11.5" font-weight="700" fill="#94a3b8" letter-spacing="1">{html.escape(lbl)}</text>
  </g>""")

    save("social-preview.svg", f"""<svg xmlns="http://www.w3.org/2000/svg" width="1280" height="640" viewBox="0 0 1280 640">
  <defs>
    <linearGradient id="ogBg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#050914"/>
      <stop offset="52%" stop-color="#0b132b"/>
      <stop offset="100%" stop-color="#061626"/>
    </linearGradient>
    <radialGradient id="ogGlow1" cx="22%" cy="38%" r="48%">
      <stop offset="0%" stop-color="#fbbf24" stop-opacity="0.20"/>
      <stop offset="100%" stop-color="#fbbf24" stop-opacity="0"/>
    </radialGradient>
    <radialGradient id="ogGlow2" cx="78%" cy="42%" r="48%">
      <stop offset="0%" stop-color="#22d3ee" stop-opacity="0.24"/>
      <stop offset="100%" stop-color="#818cf8" stop-opacity="0"/>
    </radialGradient>
    <linearGradient id="ogGold" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#fde68a"/>
      <stop offset="50%" stop-color="#fbbf24"/>
      <stop offset="100%" stop-color="#f59e0b"/>
    </linearGradient>
    <linearGradient id="ogBar" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="#fbbf24"/>
      <stop offset="38%" stop-color="#22d3ee"/>
      <stop offset="72%" stop-color="#818cf8"/>
      <stop offset="100%" stop-color="#34d399"/>
    </linearGradient>
    <linearGradient id="ogWater" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="#22d3ee" stop-opacity="0.15"/>
      <stop offset="35%" stop-color="#22d3ee" stop-opacity="0.95"/>
      <stop offset="70%" stop-color="#34d399" stop-opacity="0.9"/>
      <stop offset="100%" stop-color="#34d399" stop-opacity="0.1"/>
    </linearGradient>
    <pattern id="ogGrid" width="44" height="44" patternUnits="userSpaceOnUse">
      <path d="M 44 0 L 0 0 0 44" fill="none" stroke="#22d3ee" stroke-width="0.7" stroke-opacity="0.065"/>
    </pattern>
  </defs>
  <rect width="1280" height="640" fill="url(#ogBg)"/>
  <rect width="1280" height="640" fill="url(#ogGlow1)"/>
  <rect width="1280" height="640" fill="url(#ogGlow2)"/>
  <rect width="1280" height="640" fill="url(#ogGrid)"/>
  <rect x="20" y="20" width="1240" height="600" rx="28" fill="none" stroke="#24304a" stroke-width="2.4"/>
  <rect x="72" y="20" width="1136" height="4" rx="2" fill="url(#ogBar)"/>

  <!-- Top Pill -->
  <g transform="translate(418, 56)">
    <rect width="444" height="40" rx="20" fill="#0b1326" stroke="#22d3ee" stroke-width="1.4" stroke-opacity="0.68"/>
    <circle cx="24" cy="20" r="5.5" fill="#34d399"/>
    <text x="234" y="25.5" text-anchor="middle" font-family="{FONT_MONO}" font-size="14.5" font-weight="700" fill="#e2e8f0">100% NON-ROOT · ARM64 · {html.escape(ver)}</text>
  </g>

  <!-- Vector Duck Mascot carrying stacked OCI containers -->
  <g transform="translate(76, 128)">
    <!-- Beak -->
    <polygon points="48,54 0,72 52,78" fill="url(#ogGold)" stroke="#f59e0b" stroke-width="1.5" stroke-linejoin="round"/>
    <!-- Tail -->
    <path d="M 218,128 Q 256,112 248,144 Q 240,164 206,162 Z" fill="#e2e8f0" stroke="#94a3b8" stroke-width="1.5"/>
    <!-- Body -->
    <ellipse cx="146" cy="144" rx="82" ry="48" fill="#f1f5f9" stroke="#cbd5e1" stroke-width="1.8"/>
    <ellipse cx="136" cy="156" rx="58" ry="26" fill="#e2e8f0" opacity="0.6"/>
    <!-- Head & Neck -->
    <path d="M 96,118 Q 84,88 86,58 Q 88,24 62,28 Q 36,32 42,66 Q 48,104 66,138 Z" fill="#f1f5f9"/>
    <circle cx="74" cy="56" r="32" fill="#f1f5f9" stroke="#cbd5e1" stroke-width="1.5"/>
    <!-- Eye -->
    <circle cx="64" cy="48" r="6" fill="#0f172a"/>
    <circle cx="62" cy="46" r="2.2" fill="#22d3ee"/>
    <!-- Stacked neon containers on back -->
    <!-- Bottom row -->
    <rect x="108" y="96" width="32" height="24" rx="4" fill="#0ea5e9" stroke="#082f49" stroke-width="1.5"/>
    <line x1="117" y1="100" x2="117" y2="116" stroke="#bae6fd" stroke-width="1.4" opacity="0.7"/>
    <line x1="129" y1="100" x2="129" y2="116" stroke="#bae6fd" stroke-width="1.4" opacity="0.7"/>
    <rect x="143" y="96" width="32" height="24" rx="4" fill="#fb7185" stroke="#4c0519" stroke-width="1.5"/>
    <line x1="152" y1="100" x2="152" y2="116" stroke="#fecdd3" stroke-width="1.4" opacity="0.7"/>
    <line x1="164" y1="100" x2="164" y2="116" stroke="#fecdd3" stroke-width="1.4" opacity="0.7"/>
    <rect x="178" y="96" width="32" height="24" rx="4" fill="#818cf8" stroke="#1e1b4b" stroke-width="1.5"/>
    <line x1="187" y1="100" x2="187" y2="116" stroke="#c7d2fe" stroke-width="1.4" opacity="0.7"/>
    <line x1="199" y1="100" x2="199" y2="116" stroke="#c7d2fe" stroke-width="1.4" opacity="0.7"/>
    <!-- Top row -->
    <rect x="125" y="70" width="32" height="24" rx="4" fill="#34d399" stroke="#064e3b" stroke-width="1.5"/>
    <line x1="134" y1="74" x2="134" y2="90" stroke="#a7f3d0" stroke-width="1.4" opacity="0.7"/>
    <line x1="146" y1="74" x2="146" y2="90" stroke="#a7f3d0" stroke-width="1.4" opacity="0.7"/>
    <rect x="160" y="70" width="32" height="24" rx="4" fill="#fbbf24" stroke="#451a03" stroke-width="1.5"/>
    <line x1="169" y1="74" x2="169" y2="90" stroke="#fef3c7" stroke-width="1.4" opacity="0.7"/>
    <line x1="181" y1="74" x2="181" y2="90" stroke="#fef3c7" stroke-width="1.4" opacity="0.7"/>
    <!-- Glowing water rail -->
    <rect x="18" y="188" width="256" height="6" rx="3" fill="url(#ogWater)"/>
  </g>

  <!-- Brand Wordmark: DUCKONTAINER -->
  <text x="364" y="286" font-family="{FONT_SANS}" font-size="88" font-weight="800" letter-spacing="-1.5">
    <tspan fill="url(#ogGold)">DUCK</tspan><tspan fill="#f8fafc">ONTAINER</tspan>
  </text>
  <rect x="366" y="302" width="820" height="4.5" rx="2.25" fill="url(#ogBar)" opacity="0.82"/>

  <!-- Tagline & Powered-by line -->
  <text x="640" y="366" text-anchor="middle" font-family="{FONT_SANS}" font-size="34" font-weight="800" fill="#f1f5f9">Run OCI containers on Android. No root needed.</text>
  <text x="640" y="408" text-anchor="middle" font-family="{FONT_MONO}" font-size="20" fill="#94a3b8">Rootless · ARM64 · No PRoot · No QEMU · powered by <tspan fill="#22d3ee" font-weight="800">vroot {html.escape(ver)}</tspan></text>

  <!-- 4 Synced Metric Chips -->
  {''.join(og_c_svg)}

  <!-- Bottom Terminal Bar -->
  <rect x="112" y="544" width="1056" height="46" rx="12" fill="#080e1c" stroke="#1f2d4a" stroke-width="1.4"/>
  <text x="142" y="573" font-family="{FONT_MONO}" font-size="19" fill="#cbd5e1"><tspan fill="#fbbf24" font-weight="800">$</tspan> vrun run alpine:latest uname -m</text>
  <text x="1138" y="573" text-anchor="end" font-family="{FONT_MONO}" font-size="16" font-weight="700" fill="#38bdf8">github.com/fatakarim/vroot</text>
</svg>
""")

    return svgs


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate or verify README animated SVGs.")
    parser.add_argument("--check", action="store_true", help="Verify existing docs/assets/*.svg match generated output.")
    args = parser.parse_args()

    data = gsb.parse_sources()
    ver = f"v{data['version']}"
    vk_n = len(data["vk_all"])
    deny_n = len(data["sb_deny"])
    notif_n = len(data["sb_notif"])
    strict_allow_n = len(data["sb_strict_allow"])
    union_n = len(data["all_explicit_union"])
    sec_tests_n = gsb.count_security_tests()

    svgs = render_all(ver, vk_n, deny_n, notif_n, strict_allow_n, union_n, sec_tests_n)

    if args.check:
        mismatches = []
        for name, expected in sorted(svgs.items()):
            path = OUT / name
            if not path.exists():
                mismatches.append(f"{name} (missing)")
            elif path.read_text(encoding="utf-8") != expected:
                mismatches.append(f"{name} (out of sync)")
        if mismatches:
            print(f"[README SVGS OUT OF SYNC] {', '.join(mismatches)}", file=sys.stderr)
            print("Run: python3 scripts/gen_readme_svgs.py", file=sys.stderr)
            return 1
        print(
            f"[README SVGS OK] {len(svgs)} SVGs in sync "
            f"({ver}: vk={vk_n}, deny={deny_n}, notif={notif_n}, "
            f"strict_allow={strict_allow_n}, union={union_n}, sec_tests={sec_tests_n})"
        )
        return 0

    OUT.mkdir(parents=True, exist_ok=True)
    for name, content in sorted(svgs.items()):
        (OUT / name).write_text(content, encoding="utf-8")
    print(f"[README SVGS GENERATED] {len(svgs)} SVGs written to {OUT} ({ver})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
