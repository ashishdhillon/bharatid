"""Parity and privacy/copy checks for web/index.html against bharatid Python engine."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from bharatid import ALL_TYPES, redact, scan

ROOT = Path(__file__).resolve().parent.parent
WEB_HTML = ROOT / "web" / "index.html"
README_MD = ROOT / "README.md"

TEST_VECTORS = [
    # Devanagari + dotted + full-width Aadhaar + Devanagari mobile
    "KYC log: Aadhaar \u0968\u0969\u096a\u096b \u096c\u096d\u096e\u096f \u0966\u0967\u0968\u096a, dotted 2345.6789.0124, full \uff12\uff13\uff14\uff15 \uff16\uff17\uff18\uff19 \uff10\uff11\uff12\uff14, call +\u096f\u0967 \u096f\u096e\u096d\u096c\u096b \u096a\u0969\u0968\u0967\u0966.",
    # Lowercase PAN & GSTIN
    "Vendor gstin 27aapfu0939f1zv, pan abcpe1234f, IFSC SBIN0001234, UPI ravi.k@okhdfcbank",
    # Invisible chars + offsets
    "ID: 2345\u200b 6789\u200c 0124 and \u0968\ufeff\u0969\u096a\u096b.\u096c\u096d\u096e\u096f.\u0966\u0967\u0968\u096a end",
    # All 13 identifier types + bad checksum + ordinary email
    (
        "GSTIN 27AAPFU0939F1ZV Aadhaar 2345 6789 0124 BadAadhaar 2345 6789 0125 "
        "DL-0420110149646 PAN ABCPE1234F TAN DELA12345B IFSC SBIN0001234 "
        "UPI ravi.k@okhdfcbank Email test@example.com Plate MH12AB1234 BH 22 BH 1234 AA "
        "EPIC ABC1234567 Passport K1234567 Mobile +91 98765 43210 "
        "PIN code 110001 A/c No: 123456789012"
    ),
    # Non-goals (must not match even with normalize=True)
    "98765.43210 | ABCPE 1234 F | abcd12345e | abc1234567 | a1234567 | mh12ab1234 | test@example.com | 110001 | 123456789012",
    # GSTIN beats embedded PAN
    "29AAGCB7383J1Z4 and 27AAPFU0939F1ZW",
]


def _extract_engine_js() -> str:
    html = WEB_HTML.read_text(encoding="utf-8")
    m = re.search(
        r"/\* BHARATID_ENGINE_START \*/(.*?)/\* BHARATID_ENGINE_END \*/",
        html,
        re.DOTALL,
    )
    assert m, "Could not locate BHARATID_ENGINE markers in web/index.html"
    return m.group(1)


def _run_node_parity(vectors):
    node = shutil.which("node")
    if not node:
        pytest.skip("node not available in PATH")
    engine_js = _extract_engine_js()
    runner = (
        engine_js
        + "\n"
        + "const input = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n"
        + "const B = globalThis.BharatID;\n"
        + "const out = input.map(({text, normalize, types}) => ({\n"
        + "  matches: B.scan(text, types, normalize),\n"
        + "  redacted: B.redact(text, types, '[{TYPE}]', normalize)\n"
        + "}));\n"
        + "process.stdout.write(JSON.stringify(out));\n"
    )
    proc = subprocess.run(
        [node, "-e", runner],
        input=json.dumps(vectors),
        text=True,
        capture_output=True,
        check=True,
    )
    return json.loads(proc.stdout)


def test_web_js_matches_python_parity():
    cases = []
    for text in TEST_VECTORS:
        for normalize in (True, False):
            cases.append({"text": text, "normalize": normalize, "types": None})
    # Also test filtered types subset
    cases.append({"text": TEST_VECTORS[3], "normalize": True, "types": ["aadhaar", "gstin", "pan"]})

    js_results = _run_node_parity(cases)
    assert len(js_results) == len(cases)

    for case, js_res in zip(cases, js_results):
        py_matches = [
            {
                "type": m.type,
                "start": m.start,
                "end": m.end,
                "text": m.text,
                "validated": m.validated,
            }
            for m in scan(case["text"], types=case["types"], normalize=case["normalize"])
        ]
        py_redacted = redact(case["text"], types=case["types"], normalize=case["normalize"])
        assert js_res["matches"] == py_matches, f"Mismatch on normalize={case['normalize']} text={case['text']!r}"
        assert js_res["redacted"] == py_redacted


def test_web_privacy_and_copy_rules():
    html = WEB_HTML.read_text(encoding="utf-8")
    readme = README_MD.read_text(encoding="utf-8")

    # Zero external scripts, stylesheets, or network calls
    assert not re.search(r"<script[^>]+src=", html, re.IGNORECASE)
    assert not re.search(r"<link[^>]+href=", html, re.IGNORECASE)
    assert "fetch(" not in html
    assert "XMLHttpRequest" not in html
    assert "sendBeacon" not in html

    # Mandatory privacy & not-legal-advice statements
    privacy_line = "Runs locally in your browser; nothing is sent anywhere."
    legal_line = (
        "This is an engineering tool, not legal advice. "
        "Check the Act and Rules text and talk to a privacy or legal professional before relying on it."
    )
    assert privacy_line in html
    assert legal_line in html
    assert privacy_line in readme
    assert legal_line in readme
    assert "https://ashishdhillon.github.io/bharatid/" in readme

    # Forbidden words check
    forbidden = [
        r"\bexpert\b",
        r"\bspecialist\b",
        r"\bcertified\b",
        r"\bauthority\b",
        r"\bcompliant\b",
        r"DPDP-compliant",
        r"nightowlschool",
    ]
    for pat in forbidden:
        assert not re.search(pat, html, re.IGNORECASE), f"Forbidden term {pat!r} in web/index.html"
        assert not re.search(pat, readme, re.IGNORECASE), f"Forbidden term {pat!r} in README.md"

    # Accessibility basics
    assert "<fieldset>" in html and "<legend>" in html
    assert 'aria-live="polite"' in html
    assert len(ALL_TYPES) == 13
