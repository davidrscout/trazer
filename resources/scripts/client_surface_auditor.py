#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
client_surface_auditor.py — Mobile, WebView, React Native/JSI & Cross-Origin Bridge Auditor

Pure Python 3 stdlib static analyzer for client/mobile/SDK repositories in Bug Bounty scope:
  1. Android `AndroidManifest.xml` (defused against XML entity/DOCTYPE abuse): exported
     activities/services/receivers/providers (explicit + implicit via `<intent-filter>`),
     unverified custom `scheme://host` deep-links, missing permissions, `grantUriPermissions`,
     `debuggable`, and `usesCleartextTraffic`.
  2. iOS `Info.plist` (`plistlib`): `CFBundleURLSchemes`, `NSAllowsArbitraryLoads`, and
     WebKit/ATS exceptions.
  3. Source-level WebView, JS-to-Native Bridge (`addJavascriptInterface`, `WKScriptMessageHandler`,
     React Native `@ReactMethod` / `TurboModule` / `jsi::HostObject`), and weak `postMessage`
     origin validation (`includes`/`indexOf` instead of strict `===`).

Strictly read-only static inspection; zero execution and zero network traffic.
"""
from __future__ import annotations

import argparse
import json
import os
import plistlib
import re
import sys
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except Exception:
    pass

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
SKIP_DIRS = {".git", "__pycache__", "node_modules", "vendor", "build", "dist", "target", ".gradle", "Pods"}
CLIENT_CODE_EXTS = {".kt", ".java", ".swift", ".m", ".mm", ".cpp", ".cc", ".h", ".hpp", ".ts", ".tsx", ".js", ".jsx"}


@dataclass
class ClientFinding:
    severity: str
    category: str
    file_path: str
    line: int
    component_or_symbol: str
    detail: str


def _android_attr(elem: ET.Element, name: str) -> str | None:
    return elem.attrib.get(f"{ANDROID_NS}{name}") or elem.attrib.get(f"android:{name}") or elem.attrib.get(name)


def audit_android_manifest(manifest_path: Path, rel_path: str) -> tuple[list[ClientFinding], list[dict]]:
    raw = manifest_path.read_text("utf-8", errors="replace")
    # Defuse XML entity expansion / DTD attacks on untrusted manifests
    if re.search(r"<!(?:DOCTYPE|ENTITY)\b", raw, re.IGNORECASE):
        return (
            [
                ClientFinding(
                    severity="HIGH",
                    category="MANIFEST_DTD_ENTITY_REJECTED",
                    file_path=rel_path,
                    line=1,
                    component_or_symbol="AndroidManifest.xml",
                    detail="Rejected XML containing DOCTYPE/ENTITY declaration (XXE/entity-expansion guard).",
                )
            ],
            [],
        )

    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return [], []

    findings: list[ClientFinding] = []
    deeplinks: list[dict] = []

    app = root.find("application")
    if app is None:
        return findings, deeplinks

    if (_android_attr(app, "debuggable") or "").lower() == "true":
        findings.append(
            ClientFinding("HIGH", "ANDROID_DEBUGGABLE_APP", rel_path, 1, "<application>", "android:debuggable=true enabled")
        )
    if (_android_attr(app, "usesCleartextTraffic") or "").lower() == "true":
        findings.append(
            ClientFinding("MEDIUM", "ANDROID_CLEARTEXT_TRAFFIC", rel_path, 1, "<application>", "android:usesCleartextTraffic=true")
        )

    for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
        for comp in app.findall(tag):
            cname = _android_attr(comp, "name") or f"<{tag}>"
            exp_attr = _android_attr(comp, "exported")
            intent_filters = comp.findall("intent-filter")
            is_exported = (exp_attr or "").lower() == "true" or (exp_attr is None and len(intent_filters) > 0)
            if not is_exported:
                continue

            perm = _android_attr(comp, "permission") or _android_attr(comp, "readPermission") or _android_attr(comp, "writePermission")
            grant_uri = (_android_attr(comp, "grantUriPermissions") or "").lower() == "true"

            if tag == "provider":
                sev = "HIGH" if not perm or grant_uri else "MEDIUM"
                findings.append(
                    ClientFinding(
                        sev,
                        "ANDROID_EXPORTED_PROVIDER",
                        rel_path,
                        1,
                        cname,
                        f"Exported ContentProvider (permission={perm or 'NONE'}, grantUriPermissions={grant_uri})",
                    )
                )
            elif tag in ("service", "receiver") and not perm:
                findings.append(
                    ClientFinding(
                        "HIGH",
                        f"ANDROID_EXPORTED_{tag.upper()}_NO_PERM",
                        rel_path,
                        1,
                        cname,
                        f"Exported {tag} without android:permission protection",
                    )
                )

            for ifilt in intent_filters:
                auto_verify = (_android_attr(ifilt, "autoVerify") or "").lower() == "true"
                for data_el in ifilt.findall("data"):
                    scheme = _android_attr(data_el, "scheme")
                    host = _android_attr(data_el, "host") or "*"
                    path_p = _android_attr(data_el, "pathPrefix") or _android_attr(data_el, "path") or "/"
                    if scheme:
                        deeplinks.append(
                            {
                                "component": cname,
                                "uri_pattern": f"{scheme}://{host}{path_p}",
                                "auto_verify": auto_verify,
                                "file": rel_path,
                            }
                        )
                        if scheme.lower() not in ("http", "https") and not perm:
                            findings.append(
                                ClientFinding(
                                    "MEDIUM",
                                    "ANDROID_CUSTOM_DEEPLINK_SCHEME",
                                    rel_path,
                                    1,
                                    cname,
                                    f"Custom deep-link `{scheme}://{host}{path_p}` (unverified custom schemes are hijackable on-device; audit Intent parameter sinks)",
                                )
                            )
                        elif scheme.lower() in ("http", "https") and not auto_verify:
                            findings.append(
                                ClientFinding(
                                    "MEDIUM",
                                    "ANDROID_APPLINK_WITHOUT_AUTOVERIFY",
                                    rel_path,
                                    1,
                                    cname,
                                    f"HTTP(S) intent-filter `{scheme}://{host}{path_p}` lacks android:autoVerify=true",
                                )
                            )
    return findings, deeplinks


def audit_ios_plist(plist_path: Path, rel_path: str) -> tuple[list[ClientFinding], list[dict]]:
    try:
        data = plistlib.loads(plist_path.read_bytes())
    except Exception:
        return [], []
    if not isinstance(data, dict):
        return [], []

    findings: list[ClientFinding] = []
    deeplinks: list[dict] = []

    for url_type in data.get("CFBundleURLTypes", []) or []:
        if not isinstance(url_type, dict):
            continue
        role = url_type.get("CFBundleTypeRole", "Editor")
        for scheme in url_type.get("CFBundleURLSchemes", []) or []:
            deeplinks.append({"component": f"Info.plist ({role})", "uri_pattern": f"{scheme}://*", "auto_verify": False, "file": rel_path})
            findings.append(
                ClientFinding(
                    "MEDIUM",
                    "IOS_CUSTOM_URL_SCHEME",
                    rel_path,
                    1,
                    str(scheme),
                    f"Custom iOS URL scheme `{scheme}://` registered (trace application(_:open:options:) sink validation)",
                )
            )

    ats = data.get("NSAppTransportSecurity")
    if isinstance(ats, dict) and ats.get("NSAllowsArbitraryLoads") is True:
        findings.append(
            ClientFinding("MEDIUM", "IOS_ATS_ARBITRARY_LOADS", rel_path, 1, "NSAppTransportSecurity", "NSAllowsArbitraryLoads=true")
        )
    return findings, deeplinks


CODE_PATTERNS: list[tuple[str, str, re.Pattern[str], str]] = [
    (
        "HIGH",
        "WEBVIEW_JS_NATIVE_BRIDGE",
        re.compile(r"\b(?:addJavascriptInterface\s*\(|WKScriptMessageHandler\b|userContentController\.add\s*\()"),
        "JavaScript-to-Native WebView bridge exposed; verify strict origin allowlist before loading URLs",
    ),
    (
        "HIGH",
        "WEBVIEW_UNIVERSAL_FILE_ACCESS",
        re.compile(r"\b(?:setAllowUniversalAccessFromFileURLs|setAllowFileAccessFromFileURLs|allowFileAccessFromFileURLs)\s*(?:\(\s*true|=\s*true)", re.IGNORECASE),
        "WebView allows file:// cross-origin / file read access",
    ),
    (
        "HIGH",
        "WEBVIEW_SSL_ERROR_PROCEED",
        re.compile(r"\bonReceivedSslError\b[\s\S]{0,250}?\.\s*proceed\s*\("),
        "WebView ignores TLS certificate errors via SslErrorHandler.proceed()",
    ),
    (
        "HIGH",
        "WEBVIEW_INTENT_URL_SINK",
        re.compile(r"\b(?:loadUrl|evaluateJavascript)\s*\([^\n]{0,120}?(?:getIntent|getDataString|getQueryParameter|intent\.data)", re.IGNORECASE),
        "WebView loads or evaluates URL/JS derived directly from incoming Intent/deep-link",
    ),
    (
        "MEDIUM",
        "REACT_NATIVE_JSI_BRIDGE_METHOD",
        re.compile(r"(?:@ReactMethod\b|\bclass\s+[A-Za-z0-9_]+\s*:\s*public\s+jsi::HostObject\b|\bTurboModule\b)"),
        "React Native / JSI native bridge entrypoint; verify argument type & path/URL validation",
    ),
]

RX_POSTMESSAGE_LISTENER = re.compile(
    r"""addEventListener\s*\(\s*["']message["']|\.onmessage\s*=""",
)
RX_WEAK_ORIGIN_CHECK = re.compile(
    r"""origin\s*\.\s*(?:includes|indexOf|startsWith|endsWith|match|search)\s*\("""
)
RX_STRICT_ORIGIN_CHECK = re.compile(
    r"""origin\s*(?:===|!==|==|!=)\s*|[A-Za-z0-9_.]+\.has\s*\(\s*[A-Za-z0-9_.]*origin\s*\)"""
)


def _audit_client_code_file(abs_p: Path, rel_p: str) -> list[ClientFinding]:
    try:
        text = abs_p.read_text("utf-8", errors="replace")
    except OSError:
        return []
    findings: list[ClientFinding] = []
    lines = text.splitlines()

    for sev, cat, rx, note in CODE_PATTERNS:
        for m in rx.finditer(text):
            lineno = text.count("\n", 0, m.start()) + 1
            snippet = lines[lineno - 1].strip()[:120] if lineno <= len(lines) else ""
            findings.append(ClientFinding(sev, cat, rel_p, lineno, snippet, note))

    for m in RX_POSTMESSAGE_LISTENER.finditer(text):
        lineno = text.count("\n", 0, m.start()) + 1
        window = text[m.start() : min(len(text), m.start() + 700)]
        if RX_WEAK_ORIGIN_CHECK.search(window):
            findings.append(
                ClientFinding(
                    "HIGH",
                    "POSTMESSAGE_BYPASSABLE_ORIGIN_CHECK",
                    rel_p,
                    lineno,
                    "postMessage handler",
                    "Message listener checks event.origin using substring/regex helper (includes/indexOf/endsWith) instead of exact origin equality",
                )
            )
        elif not RX_STRICT_ORIGIN_CHECK.search(window):
            findings.append(
                ClientFinding(
                    "HIGH",
                    "POSTMESSAGE_MISSING_ORIGIN_CHECK",
                    rel_p,
                    lineno,
                    "postMessage handler",
                    "Message listener processes event.data without visible strict event.origin equality/Set allowlist check",
                )
            )

    return findings


def audit_client_repo(repo: Path) -> dict:
    repo = repo.resolve()
    findings: list[ClientFinding] = []
    deeplinks: list[dict] = []
    manifests_scanned = 0
    code_files_scanned = 0

    for dirpath, dirs, files in os.walk(repo):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for fn in sorted(files):
            abs_p = Path(dirpath) / fn
            rel_p = abs_p.relative_to(repo).as_posix()
            if fn == "AndroidManifest.xml":
                manifests_scanned += 1
                f_list, d_list = audit_android_manifest(abs_p, rel_p)
                findings.extend(f_list)
                deeplinks.extend(d_list)
            elif fn == "Info.plist":
                manifests_scanned += 1
                f_list, d_list = audit_ios_plist(abs_p, rel_p)
                findings.extend(f_list)
                deeplinks.extend(d_list)
            elif os.path.splitext(fn)[1].lower() in CLIENT_CODE_EXTS:
                try:
                    if abs_p.stat().st_size <= 1_500_000:
                        code_files_scanned += 1
                        findings.extend(_audit_client_code_file(abs_p, rel_p))
                except OSError:
                    pass

    sev_rank = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    findings.sort(key=lambda f: (sev_rank.get(f.severity, 9), f.file_path, f.line))
    return {
        "repo": str(repo),
        "manifests_scanned": manifests_scanned,
        "code_files_scanned": code_files_scanned,
        "deeplinks_discovered": len(deeplinks),
        "findings_count": len(findings),
        "deeplinks": deeplinks[:40],
        "findings": [asdict(f) for f in findings[:60]],
    }


def run_self_test() -> dict:
    """Deterministic self-test used by regression_harness Guardian G17."""
    with tempfile.TemporaryDirectory(prefix="trazer_client_") as td:
        root = Path(td)
        (root / "AndroidManifest.xml").write_text(
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app">\n'
            '  <application android:debuggable="false">\n'
            '    <activity android:name=".DeepLinkWebActivity" android:exported="true">\n'
            '      <intent-filter>\n'
            '        <data android:scheme="metaapp" android:host="webview" />\n'
            '      </intent-filter>\n'
            '    </activity>\n'
            '    <provider android:name=".TokenProvider" android:exported="true" android:grantUriPermissions="true" />\n'
            '  </application>\n'
            '</manifest>\n',
            encoding="utf-8",
        )
        (root / "DeepLinkWebActivity.kt").write_text(
            "class DeepLinkWebActivity {\n"
            "  fun onCreate() {\n"
            "    webView.addJavascriptInterface(NativeAuthBridge(), 'NativeBridge')\n"
            "    webView.loadUrl(intent.dataString)\n"
            "  }\n"
            "}\n",
            encoding="utf-8",
        )
        (root / "oauth_bridge.ts").write_text(
            "window.addEventListener('message', (event) => {\n"
            "  if (event.origin.endsWith('.example.com')) {\n"
            "    window.postToken(event.data);\n"
            "  }\n"
            "});\n",
            encoding="utf-8",
        )

        res = audit_client_repo(root)
        cats = {f["category"] for f in res["findings"]}
        required = {
            "ANDROID_EXPORTED_PROVIDER",
            "ANDROID_CUSTOM_DEEPLINK_SCHEME",
            "WEBVIEW_JS_NATIVE_BRIDGE",
            "WEBVIEW_INTENT_URL_SINK",
            "POSTMESSAGE_BYPASSABLE_ORIGIN_CHECK",
        }
        missing = required - cats
        if missing:
            raise AssertionError(f"client_surface_auditor missed categories: {missing} (got {cats})")

    return {
        "status": "PASS",
        "findings_count": res["findings_count"],
        "deeplinks": res["deeplinks_discovered"],
        "categories_verified": sorted(required),
    }


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Trazer mobile, WebView, JSI & postMessage static client auditor")
    sub = ap.add_subparsers(dest="subcmd", required=True)

    p_sc = sub.add_parser("scan", help="Scan unpacked client/mobile/web repository for manifest & bridge vulnerabilities")
    p_sc.add_argument("repo", help="Path to local repository")
    p_sc.add_argument("--json", action="store_true")

    p_st = sub.add_parser("self-test", help="Run deterministic offline verification")
    p_st.add_argument("--json", action="store_true")
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)

    if args.subcmd == "self-test":
        res = run_self_test()
        print(
            json.dumps(res, indent=2, ensure_ascii=False)
            if args.json
            else f"[PASS] client_surface_auditor self-test: findings={res['findings_count']}, deeplinks={res['deeplinks']}"
        )
        return 0

    if args.subcmd == "scan":
        res = audit_client_repo(Path(args.repo))
        if args.json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        else:
            print(
                f"=== TRAZER CLIENT / MOBILE / BRIDGE AUDIT ===\n"
                f"Manifests: {res['manifests_scanned']} | Code files: {res['code_files_scanned']} | "
                f"Deep-links: {res['deeplinks_discovered']} | Findings: {res['findings_count']}"
            )
            for f in res["findings"][:25]:
                print(f"  [{f['severity']:<6}] {f['file_path']}:{f['line']} [{f['category']}] {f['component_or_symbol']} -> {f['detail']}")
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
