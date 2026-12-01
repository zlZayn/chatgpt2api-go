#!/usr/bin/env python3
"""卡密批量登录：邮箱+密码+TOTP → refresh_token → 直接导入 chatgpt2api。

卡密每行 4 段，`----` 分隔：邮箱----密码----TOTP密钥----access_token

用法:
    python tools/card_login.py data/cards.txt
    python tools/card_login.py data/cards.txt --only 1 2      # 只跑第 1、2 个
    python tools/card_login.py data/cards.txt --no-import    # 只换 token，不导入
    python tools/card_login.py data/cards.txt --force        # 忽略已完成记录

依赖: playwright（含 chromium）、curl_cffi
    python -m pip install playwright curl_cffi && python -m playwright install chromium
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import struct
import sys
import time
import uuid
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlparse

import curl_cffi.requests as http
from playwright.sync_api import TimeoutError as PWTimeout
from playwright.sync_api import sync_playwright

AUTH = "https://auth.openai.com"
TOKEN = "https://auth.openai.com/oauth/token"
CLIENT_ID = "app_2SKx67EdpoN0G6j64rFvigXD"
REDIRECT = "https://platform.openai.com/auth/callback"
AUDIENCE = "https://api.openai.com/v1"
AUTH0_CLIENT = 'eyJuYW1lIjoiYXV0aDAtc3BhLmpzIiwidmVyc2lvbiI6IjEuMjEuMCJ9'
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36")
OTP_SELECTOR = "input[autocomplete='one-time-code'], input[name*=code], input[inputmode='numeric']"


def totp(secret: str) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    digest = hmac.new(key, struct.pack(">Q", int(time.time() // 30)), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    return str((struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1000000).zfill(6)


def jwt_exp(token: str) -> float:
    try:
        payload = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        return float(claims.get("exp") or 0)
    except Exception:
        return 0.0


def read_cards(path: Path) -> list[tuple[str, str, str]]:
    cards = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        parts = [p.strip() for p in line.split("----")]
        if len(parts) < 3:
            raise SystemExit(f"卡密格式不对（需要 邮箱----密码----TOTP）：{line[:40]}…")
        cards.append((parts[0], parts[1], parts[2]))
    if not cards:
        raise SystemExit("卡密文件里没有有效行")
    return cards


def browser_login(email: str, password: str, secret: str, proxy: str | None, headless: bool) -> tuple[str, str]:
    """走完整登录流程，返回 (authorization code, pkce verifier)。"""
    verifier = base64.urlsafe_b64encode(uuid.uuid4().bytes * 2).rstrip(b"=").decode()
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    params = {
        "issuer": AUTH, "client_id": CLIENT_ID, "audience": AUDIENCE,
        "redirect_uri": REDIRECT, "device_id": str(uuid.uuid4()),
        "screen_hint": "login_or_signup", "max_age": "0",
        "scope": "openid profile email offline_access",
        "response_type": "code", "response_mode": "query",
        "state": uuid.uuid4().hex, "nonce": uuid.uuid4().hex,
        "code_challenge": challenge, "code_challenge_method": "S256",
        "auth0Client": AUTH0_CLIENT, "login_hint": email,
    }
    found: dict[str, str] = {}

    def on_response(resp):
        if "code=" in resp.url and "callback" in resp.url:
            code = parse_qs(urlparse(resp.url).query).get("code")
            if code:
                found["code"] = code[0]

    with sync_playwright() as pw:
        browser = pw.chromium.launch(
            headless=headless,
            proxy={"server": proxy} if proxy else None,
            args=["--disable-blink-features=AutomationControlled", "--no-sandbox"],
        )
        page = browser.new_context(user_agent=UA, viewport={"width": 1280, "height": 860},
                                   locale="en-US").new_page()
        context = page.context  # 保持引用，避免 context 被 GC 回收导致页面提前关闭
        page.on("response", on_response)
        try:
            page.goto(f"{AUTH}/api/accounts/authorize?{urlencode(params)}", wait_until="load", timeout=120_000)
            page.wait_for_timeout(4000)

            def visible(selector: str) -> bool:
                locator = page.locator(selector)
                return locator.count() > 0 and locator.first.is_visible()

            if visible("input[type=email]"):
                page.locator("input[type=email]").first.fill(email)
                page.keyboard.press("Enter")
                page.wait_for_timeout(5000)

            if not visible("input[type=password]"):
                raise RuntimeError(f"未出现密码框（{page.url[:70]}）")
            page.locator("input[type=password]").first.fill(password)
            page.keyboard.press("Enter")
            page.wait_for_timeout(6000)

            for _ in range(3):
                if not visible(OTP_SELECTOR):
                    break
                page.locator(OTP_SELECTOR).first.fill(totp(secret))
                page.keyboard.press("Enter")
                page.wait_for_timeout(6000)

            try:
                page.wait_for_url("**/auth/callback**", timeout=25_000)
            except PWTimeout:
                err = (page.inner_text("body") or "")[:120].replace("\n", " ")
                raise RuntimeError(f"未跳回 callback：{err or page.url[:70]}") from None
        finally:
            browser.close()

    if not found.get("code"):
        raise RuntimeError("未捕获到 authorization code")
    return found["code"], verifier


def exchange(code: str, verifier: str, proxy: str | None) -> dict[str, str]:
    with http.Session(impersonate="chrome", verify=False, proxy=proxy, timeout=60) as session:
        resp = session.post(
            TOKEN,
            headers={"accept": "application/json", "content-type": "application/json",
                     "user-agent": UA, "origin": "https://platform.openai.com",
                     "referer": "https://platform.openai.com/"},
            json={"client_id": CLIENT_ID, "code_verifier": verifier, "grant_type": "authorization_code",
                  "code": code, "redirect_uri": REDIRECT},
        )
        data = resp.json() if resp.text else {}
        if resp.status_code != 200 or not data.get("access_token") or not data.get("refresh_token"):
            raise RuntimeError(f"换 token 失败 HTTP {resp.status_code}: {str(data)[:150]}")

        # 立刻验证可续期；RT 会轮换，以新下发的为准
        renew = session.post(
            TOKEN,
            headers={"accept": "application/json",
                     "content-type": "application/x-www-form-urlencoded", "user-agent": UA},
            data={"grant_type": "refresh_token", "refresh_token": data["refresh_token"],
                  "client_id": CLIENT_ID},
        )
        renewed = renew.json() if renew.text else {}
        if renew.status_code == 200 and renewed.get("access_token"):
            data["access_token"] = renewed["access_token"]
            data["refresh_token"] = renewed.get("refresh_token") or data["refresh_token"]
            data["id_token"] = renewed.get("id_token") or data.get("id_token", "")
            data["renew_verified"] = True
        else:
            data["renew_verified"] = False
        return {k: str(data.get(k) or "") for k in ("access_token", "refresh_token", "id_token")} | {
            "renew_verified": str(data["renew_verified"])
        }


def import_accounts(api: str, key: str, payload: list[dict]) -> dict:
    with http.Session(impersonate="chrome", verify=False, timeout=180) as session:
        resp = session.post(f"{api.rstrip('/')}/api/accounts",
                            headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
                            json=payload)
        if resp.status_code != 200:
            raise RuntimeError(f"导入失败 HTTP {resp.status_code}: {(resp.text or '')[:200]}")
        return resp.json()


def main() -> int:
    parser = argparse.ArgumentParser(description="卡密批量登录并导入 chatgpt2api")
    parser.add_argument("cards", type=Path, help="卡密文件")
    parser.add_argument("--api", default="http://127.0.0.1:3000", help="chatgpt2api 地址")
    parser.add_argument("--key", default="", help="管理员密钥（默认读 config.yaml 的 api-key）")
    parser.add_argument("--proxy", default="http://127.0.0.1:7897", help="出口代理；留空则直连")
    parser.add_argument("--only", nargs="+", type=int, help="只处理指定序号（从 1 开始）")
    parser.add_argument("--no-import", action="store_true", help="只换 token，不写入服务")
    parser.add_argument("--force", action="store_true", help="忽略已完成的记录，重新登录")
    parser.add_argument("--headless", action="store_true", help="无头浏览器（更容易被风控）")
    parser.add_argument("--delay", type=float, default=10.0, help="账号间隔秒数")
    args = parser.parse_args()

    cards = read_cards(args.cards)
    state_path = args.cards.with_suffix(".tokens.json")
    state: dict[str, dict] = {}
    if state_path.exists() and not args.force:
        state = json.loads(state_path.read_text(encoding="utf-8"))

    key = args.key
    if not key and not args.no_import:
        for candidate in (Path("config.yaml"), args.cards.parent.parent / "config.yaml"):
            if candidate.exists():
                for line in candidate.read_text(encoding="utf-8").splitlines():
                    if line.strip().startswith("api-key:"):
                        key = line.split(":", 1)[1].strip().strip('"\'')
                        break
            if key:
                break
        if not key:
            return print("缺少管理员密钥：用 --key 指定，或在 config.yaml 里配 api-key") or 2

    targets = [i for i in (args.only or range(1, len(cards) + 1)) if 1 <= i <= len(cards)]
    ok = skip = fail = 0

    for index in targets:
        email, password, secret = cards[index - 1]
        tag = f"[{index}/{len(cards)}]"
        if not args.force and state.get(email, {}).get("refresh_token"):
            print(f"{tag} 跳过（已登录） {email}")
            skip += 1
            continue

        print(f"{tag} 登录 {email} …", flush=True)
        try:
            code, verifier = browser_login(email, password, secret, args.proxy or None, args.headless)
            tokens = exchange(code, verifier, args.proxy or None)
            if tokens["renew_verified"] != "True":
                print(f"{tag} 警告：RT 续期验证未通过，仍然保存")
            state[email] = {"access_token": tokens["access_token"],
                            "refresh_token": tokens["refresh_token"],
                            "id_token": tokens["id_token"]}
            state_path.write_text(json.dumps(state, indent=2, ensure_ascii=False), encoding="utf-8")

            if args.no_import:
                print(f"{tag} OK  RT {len(tokens['refresh_token'])} 字节")
            else:
                result = import_accounts(args.api, key, [{
                    "email": email,
                    "access_token": tokens["access_token"],
                    "refresh_token": tokens["refresh_token"],
                    "id_token": tokens["id_token"],
                    "type": "free",
                }])
                print(f"{tag} OK  导入 added={result.get('added')} skipped={result.get('skipped')}")
            ok += 1
        except Exception as exc:
            print(f"{tag} 失败 {type(exc).__name__}: {str(exc)[:160]}")
            fail += 1

        if index != targets[-1]:
            time.sleep(args.delay)

    expiring = [(e, jwt_exp(v["access_token"])) for e, v in state.items() if v.get("access_token")]
    if expiring:
        soonest = min(exp for _, exp in expiring)
        print(f"\n汇总: 成功 {ok} / 跳过 {skip} / 失败 {fail}"
              f" | 最早到期 {time.strftime('%Y-%m-%d %H:%M', time.localtime(soonest))}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
