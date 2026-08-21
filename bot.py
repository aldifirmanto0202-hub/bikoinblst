# bot.py
import json, re, time, threading, requests, sys, os, subprocess, uuid, random, string, base64
from datetime import datetime
from pathlib import Path
from auth import (
    get_valid_session, load_accounts, save_accounts, save_account,
    delete_account, list_accounts, get_account,
    sign_in_limited_account, exchange_custom_token,
    create_firebase_account, link_limited_account
)
from crypto import generate_sig

# ── PATH ─────────────────────────────────────────────────
BASE_DIR     = Path(__file__).parent
SESSIONS_DIR = BASE_DIR / "sessions"
SESSIONS_DIR.mkdir(exist_ok=True)

APPCHECK_FILE = SESSIONS_DIR / "appcheck.txt"
FRIDA_SCRIPT  = SESSIONS_DIR / "frida_appcheck.js"
FRIDA_SERVER  = "/data/local/tmp/frida-server"
TARGET_PKG    = "app.getloaded.bitcoinblast"
BASE_URL      = "https://us-central1-loaded-93189.cloudfunctions.net"
COOLDOWN      = 30


# ── FRIDA ────────────────────────────────────────────────
def start_frida_server():
    try:
        result = subprocess.run(
            ["su", "-c", "pgrep frida-server"],
            capture_output=True, text=True, timeout=5
        )
        if result.stdout.strip():
            return True
        subprocess.Popen(
            ["su", "-c", f"{FRIDA_SERVER} &"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        time.sleep(2)
        return True
    except Exception:
        return False

def start_frida_hook():
    try:
        subprocess.Popen(
            ["frida", "-H", "127.0.0.1", "-f", TARGET_PKG, "-l", str(FRIDA_SCRIPT)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
    except Exception:
        pass

def get_appcheck_token():
    if not APPCHECK_FILE.exists():
        return None
    token = APPCHECK_FILE.read_text().strip()
    return token if token.startswith("eyJ") else None

def get_token_exp(token: str) -> int:
    try:
        parts = token.split(".")
        if len(parts) < 2:
            return 0
        padded = parts[1] + "=" * (-len(parts[1]) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded))
        return payload.get("exp", 0)
    except Exception:
        return 0

def is_token_valid(token: str) -> bool:
    if not token or not token.startswith("eyJ"):
        return False
    exp = get_token_exp(token)
    return time.time() < exp - 3600

def ensure_appcheck(appcheck_ref: list):
    token = get_appcheck_token()
    if is_token_valid(token):
        appcheck_ref[0] = token
        return True

    print("\n⚙️  AppCheck expired atau tidak ada. Spawn app untuk capture token baru...")
    start_frida_hook()

    for _ in range(60):
        time.sleep(1)
        token = get_appcheck_token()
        if is_token_valid(token):
            appcheck_ref[0] = token
            print("✅ AppCheck token berhasil di-capture.")
            return True

    print("⚠️  Gagal capture token otomatis. Buka app Bitcoin Blast manual, lalu tekan Enter...")
    input()
    token = get_appcheck_token()
    if token:
        appcheck_ref[0] = token
        return True
    return False


# ── FINGERPRINT ──────────────────────────────────────────
def _rand_guid():
    return str(uuid.uuid4())

def _rand_bling_guid(length=28):
    chars = string.ascii_letters + string.digits
    return ''.join(random.choices(chars, k=length))

def _rand_adjust():
    return ''.join(random.choices('0123456789abcdef', k=32))

def generate_fingerprint():
    return {
        "blingdeviceguid": _rand_bling_guid(),
        "appdeviceguid":   _rand_guid(),
        "appsetid":        _rand_guid(),
        "adjustid":        _rand_adjust(),
        "advertid":        _rand_guid(),
        "instanceId":      "",
        "user_pseudo_id":  _rand_adjust(),
    }

def load_fingerprint(email: str) -> dict:
    acc = get_account(email)
    if acc and acc.get("fingerprint"):
        return acc["fingerprint"]
    fp = generate_fingerprint()
    save_account(email, {"fingerprint": fp})
    return fp


# ── DEVICE TEMPLATE ──────────────────────────────────────
def make_device(fp: dict) -> dict:
    return {
        "adjustid": fp["adjustid"],
        "advertid": fp["advertid"],
        "advertidtracking": "True", "allowtracking": "True",
        "android_api_level": {"@type": "type.googleapis.com/google.protobuf.Int64Value", "value": "30"},
        "android_available_memory": {"@type": "type.googleapis.com/google.protobuf.Int64Value", "value": "2048946176"},
        "android_total_memory": {"@type": "type.googleapis.com/google.protobuf.Int64Value", "value": "5909716992"},
        "appdeviceguid": fp["appdeviceguid"],
        "appsetid": fp["appsetid"],
        "blingdeviceguid": fp["blingdeviceguid"],
        "bundleid": "app.getloaded.bitcoinblast",
        "cell_network_country_iso": "id", "cell_network_operator": "51010",
        "cell_network_operator_name": "Telkomsel", "cell_network_roaming": "False",
        "cell_phone_type": "1", "cell_provider_collected": "True",
        "cell_sim_country_iso": "id", "cell_sim_operator": "51010",
        "cell_sim_operator_name": "TELKOMSEL", "cell_sim_state": "5",
        "game_caps": {"minigame": "1.0", "fishing": "1.0", "streak": "3.0"},
        "instanceId": "", "language": "English",
        "net_capability_internet": "True", "net_capability_validated": "True",
        "net_metered": "False", "net_transport_cellular": "False",
        "net_transport_collected": "True", "net_transport_ethernet": "False",
        "net_transport_vpn": "False", "net_transport_wifi": "True",
        "platform": "Android",
        "play_install_begin_server_ts": "1786735055", "play_install_begin_ts": "1786735056",
        "play_install_referrer": "utm_source=google-play&utm_medium=organic",
        "play_install_referrer_fetched": "True",
        "remote_catalogs": ["catalog_bling-content.bin"],
        "sdkversion": "2.00",
        "session_ad_count": {"@type": "type.googleapis.com/google.protobuf.Int64Value", "value": "0"},
        "sys_audio": "True",
        "sys_batteryLevel": {"@type": "type.googleapis.com/google.protobuf.Int64Value", "value": "27"},
        "sys_batteryStatus": "Charging", "sys_deviceModel": "Xiaomi Redmi Note 8 Pro",
        "sys_deviceType": "Handheld", "sys_graphicsDeviceName": "Mali-G76 MC4",
        "sys_gyro": "True", "sys_location": "True",
        "sys_os": "Android OS 11 / API-30 (RP1A.200720.011/V12.5.6.0.RGGIDXM)",
        "sys_unityGenuine": "True", "sys_vibration": "True",
        "timezoneoffset": "7", "user_pseudo_id": fp.get("user_pseudo_id", "6b95704d7ee2644cdf1aa0bd369f2465"),
        "usr_notifications": "True", "utm_medium": "organic", "utm_source": "google-play",
        "version": "3.6.5",
        "input_buffer": [],
        "shake_buffer": {"small": [], "large": [], "medium": []},
        "adw_since_lc": "False",
    }


# ── REQUEST ──────────────────────────────────────────────
def hdrs(token, appcheck):
    return {
        "Authorization":       f"Bearer {token}",
        "X-Firebase-AppCheck": appcheck,
        "Content-Type":        "application/json; charset=utf-8",
        "User-Agent":          "okhttp/4.12.0",
    }

def make_payload(fp, session, extra=None):
    data = make_device(fp)
    data.update({
        "luid":           session["uid"] + "_L",
        "lastuid":        session["uid"] + "_L",
        "currenttimeutc": str(time.time() * 1000),
        "win_count":      {"@type": "type.googleapis.com/google.protobuf.Int64Value", "value": "0"},
        "lose_count":     {"@type": "type.googleapis.com/google.protobuf.Int64Value", "value": "0"},
        "client_time":    {"@type": "type.googleapis.com/google.protobuf.Int64Value", "value": "10"},
    })
    if extra:
        data.update(extra)
    data["sig"] = generate_sig(data, session["uid"])
    return data


# ── ENDPOINTS ────────────────────────────────────────────
def user_reward_config(session, appcheck, fp):
    data = make_payload(fp, session)
    resp = requests.post(
        f"{BASE_URL}/blingsdk-userRewardConfig",
        headers=hdrs(session["idToken"], appcheck),
        json={"data": data}, timeout=20
    )
    return resp.json()

def level_complete(session, appcheck, fp, lc_count):
    lvl  = (lc_count % 50) + 1
    data = make_payload(fp, session, {
        "game_level":       {"@type": "type.googleapis.com/google.protobuf.Int64Value", "value": str(lvl)},
        "won_last":         "True",
        "lc_last_time":     {"@type": "type.googleapis.com/google.protobuf.Int64Value", "value": "-1"},
        "lc_session_count": {"@type": "type.googleapis.com/google.protobuf.Int64Value", "value": str(lc_count + 1)},
        "win_count":        {"@type": "type.googleapis.com/google.protobuf.Int64Value", "value": str(lc_count + 1)},
        "client_time":      {"@type": "type.googleapis.com/google.protobuf.Int64Value", "value": "135"},
    })
    resp = requests.post(
        f"{BASE_URL}/blingsdk-levelComplete",
        headers=hdrs(session["idToken"], appcheck),
        json={"data": data}, timeout=20
    )
    return resp.json()

def quest_complete(session, appcheck, fp, quest_id):
    data = make_payload(fp, session, {"questId": quest_id})
    resp = requests.post(
        f"{BASE_URL}/blingsdk-questComplete",
        headers=hdrs(session["idToken"], appcheck),
        json={"data": data}, timeout=20
    )
    return resp.json()

def polaroid_complete(session, appcheck, fp):
    data = make_payload(fp, session, {"placement": "dashboard"})
    resp = requests.post(
        f"{BASE_URL}/getPolaroid_V3",
        headers=hdrs(session["idToken"], appcheck),
        json={"data": data}, timeout=20
    )
    return resp.json()

def minigame_complete(session, appcheck, fp):
    data = make_payload(fp, session, {
        "minigameId": "minigame_fishing",
        "minigameCompleteParams": {"fishId": "f8"},
        "client_time": {"@type": "type.googleapis.com/google.protobuf.Int64Value", "value": "83"},
    })
    resp = requests.post(
        f"{BASE_URL}/blingsdk-minigameComplete",
        headers=hdrs(session["idToken"], appcheck),
        json={"data": data}, timeout=20
    )
    return resp.json()


# ── CLAIM QUEST & POLAROID ───────────────────────────────
def claim_quests(session, appcheck, fp, state):
    try:
        raw  = user_reward_config(session, appcheck, fp)
        data = raw.get("result", raw)

        quest_config  = data.get("questConfig", {})
        all_quests    = quest_config.get("quests", [])
        reset_timers  = quest_config.get("resetTimers", {})

        daily_reset = reset_timers.get("Daily", {})
        if daily_reset.get("epochId"):
            state["quest_reset_ms"] = daily_reset["epochId"] + daily_reset.get("ms", 0)

        SKIP_REWARD = {"MULTIPLIER", "CONTINUE_STREAK", "TIME_LOCKED_REWARD"}
        claimable = [
            q for q in all_quests
            if q.get("progress", 0) >= q.get("requiredProgress", 1)
            and not q.get("claimed", False)
            and q.get("rewardType", "") not in SKIP_REWARD
            and q.get("canAutoClaim", True)
        ]

        state["quest_total"]   = len(all_quests)
        state["quest_done"]    = sum(1 for q in all_quests if q.get("claimed", False))
        state["quest_claimed"] = 0

        for q in claimable:
            qid  = q.get("id", "")
            desc = q.get("description", qid)
            if not qid:
                continue
            state["quest_current"] = f"🎯 {desc[:20]}"
            try:
                r   = quest_complete(session, appcheck, fp, qid)
                res = r.get("result", r)
                pts = res.get("pointsAwarded", 0)
                tok = res.get("streakTokensAwarded", 0)
                state["bling"] = res.get("blingPoints", state["bling"])
                if pts > 0 or tok > 0:
                    state["quest_claimed"] += 1
                    state["quest_done"]    += 1
                time.sleep(1)
            except Exception:
                pass

        state["quest_current"] = ""
        remaining = [
            q for q in all_quests
            if q.get("progress", 0) >= q.get("requiredProgress", 1)
            and not q.get("claimed", False)
            and q.get("rewardType", "") not in SKIP_REWARD
            and q.get("canAutoClaim", True)
        ]
        state["quest_all_done"] = len(remaining) == 0

    except Exception:
        state["quest_current"] = ""

def claim_polaroid(session, appcheck, fp, state):
    try:
        raw = polaroid_complete(session, appcheck, fp)
        res = raw.get("result", raw)
        pts = res.get("pointsAwarded", 0)
        if pts > 0:
            state["bling"]    = res.get("blingPoints", state["bling"])
            state["polaroid"] = f"✅ +{pts}"
        else:
            state["polaroid"] = "✖ Kosong"
    except Exception:
        state["polaroid"] = "✖ Gagal"

def claim_fishing(session, appcheck, fp, state):
    FISH_NAMES = {
        "f1": "Sardine", "f2": "Tuna",  "f3": "Salmon",   "f4": "Swordfish",
        "f5": "Marlin",  "f6": "Shark", "f7": "Whale",    "f8": "Goldfish",
    }
    bait = 0
    try:
        raw  = user_reward_config(session, appcheck, fp)
        data = raw.get("result", raw)
        if data.get("blingPoints") is not None:
            state["bling"] = data["blingPoints"]
        mg   = data.get("minigameConfig", {}).get("minigame_fishing", {})
        bait = mg.get("currentBait", 0)
        quest_config = data.get("questConfig", {})
        daily_reset  = quest_config.get("resetTimers", {}).get("Daily", {})
        if daily_reset.get("epochId"):
            state["fish_reset_ms"] = daily_reset["epochId"] + daily_reset.get("ms", 0)
    except Exception:
        pass

    if bait <= 0:
        state["fish_current"]  = "✖ Umpan habis"
        state["fish_all_done"] = True
        return

    state["fish_done"]  = 0
    state["fish_total"] = bait
    fish_ids = ["f1","f2","f3","f4","f5","f6","f7","f8"]

    for i in range(bait):
        if not state["running"]:
            break
        fish_id   = fish_ids[i % len(fish_ids)]
        fish_name = FISH_NAMES.get(fish_id, fish_id)
        state["fish_current"] = f"🎣 {i+1}/{bait} {fish_name}"
        try:
            data2 = make_payload(fp, session, {
                "minigameId": "minigame_fishing",
                "minigameCompleteParams": {"fishId": fish_id},
                "client_time": {"@type": "type.googleapis.com/google.protobuf.Int64Value", "value": "83"},
            })
            r   = requests.post(
                f"{BASE_URL}/blingsdk-minigameComplete",
                headers=hdrs(session["idToken"], appcheck),
                json={"data": data2}, timeout=20
            )
            res = r.json().get("result", {})
            if res.get("blingPoints") is not None:
                state["bling"] = res["blingPoints"]
            state["fish_done"] = i + 1
        except Exception:
            pass
        time.sleep(1)

    state["fish_current"]  = ""
    state["fish_all_done"] = True


# ── STATE PER AKUN ───────────────────────────────────────
def make_state(email):
    return {
        "email":          email,
        "bling":          0,
        "last_points":    0,
        "total_points":   0,
        "status":         "Menunggu...",
        "cooldown":       0,
        "limit":          False,
        "limit_reset":    0,
        "success":        0,
        "fail":           0,
        "running":        True,
        "quest_done":     0,
        "quest_total":    0,
        "quest_claimed":  0,
        "quest_current":  "",
        "quest_all_done": False,
        "quest_reset_ms": 0,
        "polaroid":       "—",
        "fish_done":      0,
        "fish_total":     0,
        "fish_current":   "",
        "fish_all_done":  False,
        "fish_reset_ms":  0,
        "phase":          "init",
    }


# ── WORKER PER AKUN ──────────────────────────────────────
def worker(user, state, appcheck_ref):
    email    = user["email"]
    password = user["password"]
    fp       = load_fingerprint(email)
    lc_count = 0
    backoff  = [2, 3, 5, 8, 12, 15, 20, 25]

    claimed_quest    = 0
    claimed_fishing  = 0
    claimed_polaroid = 0

    try:
        state["status"] = "🔄 Ambil data awal..."
        _sess = get_valid_session(email, password)
        _raw  = user_reward_config(_sess, appcheck_ref[0], fp)
        _data = _raw.get("result", _raw)
        if _data.get("blingPoints") is not None:
            state["bling"] = _data["blingPoints"]
        if _data.get("hasEarnedPeriodMax"):
            state["limit"]       = True
            state["limit_reset"] = _data.get("nextRewardPeriodResetAt", 0)
            state["phase"]       = "limit"
    except Exception:
        pass

    while state["running"]:
        try:
            now_ms = time.time() * 1000

            if state["limit"]:
                if now_ms < state["limit_reset"]:
                    sisa = int((state["limit_reset"] - now_ms) / 1000)
                    state["status"]   = f"⚠️ Limit"
                    state["cooldown"] = sisa
                    time.sleep(1)
                    continue
                else:
                    state["limit"]    = False
                    state["cooldown"] = 0

            session  = get_valid_session(email, password)
            appcheck = appcheck_ref[0]
            now_ms   = time.time() * 1000

            if claimed_quest == 0 or (state["quest_reset_ms"] > 0 and now_ms >= state["quest_reset_ms"]):
                state["phase"]          = "quest"
                state["status"]         = "🎯 Claim quest..."
                state["quest_all_done"] = False
                claim_quests(session, appcheck, fp, state)
                claimed_quest = now_ms

            if claimed_fishing == 0 or (state["fish_reset_ms"] > 0 and now_ms >= state["fish_reset_ms"]):
                state["phase"]         = "fishing"
                state["status"]        = "🎣 Mancing..."
                state["fish_all_done"] = False
                state["fish_done"]     = 0
                state["fish_total"]    = 0
                state["fish_current"]  = ""
                claim_fishing(session, appcheck, fp, state)
                claimed_fishing = now_ms

            if claimed_polaroid == 0:
                state["phase"]    = "polaroid"
                state["status"]   = "🖼️  Claim polaroid..."
                state["polaroid"] = "—"
                claim_polaroid(session, appcheck, fp, state)
                claimed_polaroid = now_ms

            if state["limit_reset"] > 0 and now_ms >= state["limit_reset"]:
                claimed_polaroid = 0

            state["phase"]  = "level"
            state["status"] = "⏳ Main level..."
            raw    = level_complete(session, appcheck, fp, lc_count)
            result = raw.get("result", raw)

            if result.get("hasEarnedPeriodMax"):
                state["phase"]       = "limit"
                state["limit"]       = True
                state["limit_reset"] = result.get("nextRewardPeriodResetAt", 0)
                state["bling"]       = result.get("blingPoints", state["bling"])
                state["cooldown"]    = int((state["limit_reset"] - time.time() * 1000) / 1000)
                state["status"]      = "⚠️ Limit"
                claimed_polaroid     = 0
                continue

            pts                   = result.get("pointsAwarded", 0)
            state["bling"]        = result.get("blingPoints", state["bling"])
            state["last_points"]  = pts
            state["total_points"] += pts
            state["success"]      += 1
            state["status"]       = f"✅ +{pts} poin"
            lc_count += 1

            for i in range(COOLDOWN, 0, -1):
                if not state["running"]:
                    break
                state["cooldown"] = i
                time.sleep(1)
            state["cooldown"] = 0

        except KeyboardInterrupt:
            state["running"] = False
            break
        except Exception as e:
            state["phase"]  = "error"
            state["fail"]  += 1
            state["status"] = f"❌ {str(e)[:35]}"
            delay = backoff[min(state["fail"] - 1, 7)]
            for i in range(delay, 0, -1):
                state["cooldown"] = i
                time.sleep(1)


# ── DISPLAY ──────────────────────────────────────────────
W = 42

def _row(content: str) -> str:
    import re
    visible = len(re.sub(r'\x1b\[[0-9;]*m', '', content))
    pad = W - visible
    if pad < 0:
        content = content[:W]
        pad = 0
    return f"  │ {content}{' ' * pad} │"

def _sep(char="─") -> str:
    return f"  ├{'─' * (W + 2)}┤"

def _top() -> str:
    return f"  ┌{'─' * (W + 2)}┐"

def _bot() -> str:
    return f"  └{'─' * (W + 2)}┘"

def _bar(cd, total, width=20) -> str:
    filled = int((total - min(cd, total)) / total * width) if total > 0 else width
    return "█" * filled + "░" * (width - filled)

PAGE_SIZE = 4

def display_loop(states, appcheck_ref, stop_event, page_ref):
    while not stop_event.is_set():
        now        = datetime.now().strftime("%H:%M:%S")
        total_ok   = sum(s["success"] for s in states)
        total_fail = sum(s["fail"] for s in states)
        ac_ok      = "✅" if appcheck_ref[0] else "❌"

        total_pages = max(1, (len(states) + PAGE_SIZE - 1) // PAGE_SIZE)
        page        = page_ref[0] % total_pages
        page_ref[0] = page
        start       = page * PAGE_SIZE
        page_states = states[start:start + PAGE_SIZE]

        lines = []
        lines.append(f"  ╔{'═' * (W + 2)}╗")
        lines.append(f"  ║  🎮 BITCOIN BLAST BOT  |  {now:<{W - 24}}║")
        lines.append(f"  ║  ✅ OK: {total_ok}x   ❌ Gagal: {total_fail}x{' ' * (W - 22 - len(str(total_ok)) - len(str(total_fail)))}║")
        lines.append(f"  ║  🔑 AppCheck    : {ac_ok:<{W - 17}}║")
        hal_str = f"Hal {page + 1}/{total_pages} — Enter untuk lanjut"
        lines.append(f"  ║  📄 {hal_str:<{W - 4}}║")
        lines.append(f"  ╚{'═' * (W + 2)}╝")
        lines.append("")

        for s in page_states:
            cd       = s["cooldown"]
            is_limit = s["limit"]
            phase    = s["phase"]
            email_s  = s["email"].split("@")[0][:W - 4]

            if phase == "limit":
                hrs  = cd // 3600
                mins = (cd % 3600) // 60
                secs = cd % 60
                status_line = f"⏳ Reset {hrs}j {mins}m {secs}d"
                bar_line    = None
            elif phase == "quest":
                qc   = s.get("quest_current", "")
                status_line = qc if qc else "🎯 Mengambil quest..."
                bar_line    = None
            elif phase == "polaroid":
                status_line = "🖼️  Claim polaroid..."
                bar_line    = None
            elif phase == "fishing":
                fc   = s.get("fish_current", "")
                status_line = fc if fc else "🎣 Mancing..."
                bar_line    = None
            elif phase == "error":
                status_line = s["status"][:W - 2]
                bar_line    = None
            else:
                bar         = _bar(cd, COOLDOWN)
                status_line = s["status"][:W - 2]
                bar_line    = f"⏳ [{bar}] {cd:>2}dtk"

            def _countdown(reset_ms):
                if reset_ms <= 0:
                    return ""
                sisa = int((reset_ms - time.time() * 1000) / 1000)
                if sisa <= 0:
                    return ""
                h = sisa // 3600
                m = (sisa % 3600) // 60
                s2 = sisa % 60
                return f"⏳{h}j {m}m {s2}d"

            qt   = s["quest_total"]
            qd   = s["quest_done"]
            qcl  = s.get("quest_claimed", 0)
            qcur = s.get("quest_current", "")
            q_all_done = s.get("quest_all_done", False)
            if phase == "quest" and qcur:
                quest_str = qcur[:W - 6]
            elif q_all_done:
                cd_str = _countdown(s.get("quest_reset_ms", 0))
                quest_str = f"✅ {cd_str}" if cd_str else "✅ Selesai"
            elif qt == 0:
                quest_str = "—"
            elif qcl > 0:
                quest_str = f"{qd}/{qt} ✅ +{qcl} baru"
            else:
                quest_str = f"{qd}/{qt} selesai"

            fc_done    = s.get("fish_done", 0)
            fc_total   = s.get("fish_total", 0)
            fc_cur     = s.get("fish_current", "")
            f_all_done = s.get("fish_all_done", False)
            if phase == "fishing" and fc_cur:
                fish_str = fc_cur[:W - 6]
            elif f_all_done:
                cd_str = _countdown(s.get("fish_reset_ms", 0))
                fish_str = f"✅ {cd_str}" if cd_str else "✅ Selesai"
            elif fc_cur.startswith("✖"):
                fish_str = fc_cur
            elif fc_done > 0:
                fish_str = f"✅ {fc_done}/{fc_total} dapat"
            else:
                fish_str = "—"

            if phase == "polaroid":
                polaroid_str = "🖼️ Claiming..."
            else:
                polaroid_str = s["polaroid"]

            if is_limit:
                limit_icon = "🔒"
                limit_str  = "⚠️  Limit"
            else:
                limit_icon = "🧩"
                limit_str  = "✅ Play"

            lines.append(_top())
            lines.append(_row(f"👤 {email_s}"))
            lines.append(_sep())
            lines.append(_row(f"💰 Saldo  : {s['bling']:,}  (+{s['last_points']} terakhir)"))
            lines.append(_row(f"📊 Status : {status_line}"))
            lines.append(_sep())
            lines.append(_row(f"{limit_icon} Limit  : {limit_str}"))
            lines.append(_row(f"🎯 Quest  : {quest_str}"))
            lines.append(_row(f"🖼️  Polaroid: {polaroid_str}"))
            lines.append(_row(f"🎣 Mancing: {fish_str}"))
            lines.append(_sep())
            if bar_line:
                lines.append(_row(bar_line))
            elif is_limit:
                hrs  = cd // 3600
                mins = (cd % 3600) // 60
                secs = cd % 60
                lines.append(_row(f"⏳ Reset dalam {hrs}j {mins}m {secs}d"))
            else:
                lines.append(_row(f"⏳ {s['status'][:W - 4]}"))
            lines.append(_bot())
            lines.append("")

        lines.append(f"  {'─' * (W + 4)}")
        lines.append(f"  Tekan Ctrl+C untuk stop")

        sys.stdout.write("\033[2J\033[H")
        sys.stdout.write("\n".join(lines) + "\n")
        sys.stdout.flush()
        time.sleep(1)


# ── MENU FUNGSI ──────────────────────────────────────────
def menu_lihat_akun():
    users = list_accounts()
    print("\n=== DAFTAR AKUN ===")
    if not users:
        print("  Belum ada akun.")
    for i, u in enumerate(users, 1):
        print(f"  {i}. {u['email']}")
    input("\nEnter untuk kembali...")

def menu_tambah_akun():
    print("\n=== TAMBAH AKUN ===")
    email    = input("Email    : ").strip()
    password = input("Password : ").strip()
    if not email or not password:
        print("Email/password tidak boleh kosong.")
        input("Enter untuk kembali...")
        return
    accounts = load_accounts()
    if email in accounts:
        print("Akun sudah ada.")
        input("Enter untuk kembali...")
        return
    fp = generate_fingerprint()
    save_account(email, {
        "email":       email,
        "password":    password,
        "fingerprint": fp,
    })
    print(f"✅ Akun {email} berhasil ditambah.")
    input("Enter untuk kembali...")

def menu_hapus_akun():
    users = list_accounts()
    if not users:
        print("Belum ada akun.")
        input("Enter untuk kembali...")
        return
    print("\n=== HAPUS AKUN ===")
    for i, u in enumerate(users, 1):
        print(f"  {i}. {u['email']}")
    try:
        pilih = int(input("Pilih nomor: ")) - 1
        if 0 <= pilih < len(users):
            email = users[pilih]["email"]
            konfirmasi = input(f"Hapus {email}? (y/n): ").strip().lower()
            if konfirmasi == "y":
                delete_account(email)
                print(f"✅ Akun {email} dihapus.")
            else:
                print("Dibatalkan.")
        else:
            print("Nomor tidak valid.")
    except ValueError:
        print("Input tidak valid.")
    input("Enter untuk kembali...")

def menu_daftar_akun(appcheck_ref):
    print("\n=== DAFTAR AKUN BARU ===")
    email    = input("Email baru  : ").strip()
    password = input("Password    : ").strip()

    if not email or not password:
        print("Email/password tidak boleh kosong.")
        input("Enter untuk kembali...")
        return

    accounts = load_accounts()
    if email in accounts:
        print("Akun sudah ada.")
        input("Enter untuk kembali...")
        return

    appcheck = appcheck_ref[0] if appcheck_ref[0] else get_appcheck_token()
    if not appcheck:
        print("❌ AppCheck token tidak tersedia.")
        input("Enter untuk kembali...")
        return

    try:
        fp = generate_fingerprint()
        print("⏳ Membuat akun Guest...")
        guest = sign_in_limited_account(appcheck, fp)
        luid  = guest["luid"]
        print(f"✅ Guest dibuat: {luid}")

        print("⏳ Register email ke Firebase...")
        firebase = create_firebase_account(email, password)
        uid      = firebase["uid"]
        id_token = firebase["idToken"]
        print(f"✅ Akun Firebase dibuat: {uid}")

        print("⏳ Link Guest ke akun email...")
        link_limited_account(email, uid, luid, id_token, appcheck, fp)
        print("✅ Akun berhasil di-link.")

        save_account(email, {
            "email":        email,
            "password":     password,
            "uid":          uid,
            "idToken":      firebase["idToken"],
            "refreshToken": firebase["refreshToken"],
            "expiresIn":    firebase["expiresIn"],
            "expires_at":   time.time() + int(firebase["expiresIn"]),
            "fingerprint":  fp,
        })
        print(f"\n✅ Akun {email} berhasil didaftarkan dan disimpan.")

    except Exception as e:
        print(f"\n❌ Gagal: {e}")

    input("Enter untuk kembali...")

def run_bot():
    users = list_accounts()
    if not users:
        print("\n❌ Tidak ada akun. Tambah akun dulu.")
        input("Enter untuk kembali...")
        return

    print("\n⚙️  Menyiapkan Frida server...")
    start_frida_server()

    appcheck_ref = [None]
    ensure_appcheck(appcheck_ref)

    if not appcheck_ref[0]:
        print("❌ AppCheck token tidak tersedia. Bot tidak bisa jalan.")
        input("Enter untuk kembali...")
        return

    def refresh_appcheck():
        while True:
            time.sleep(300)
            token = get_appcheck_token()
            if is_token_valid(token):
                appcheck_ref[0] = token
            elif token:
                start_frida_hook()
                for _ in range(60):
                    time.sleep(1)
                    token = get_appcheck_token()
                    if is_token_valid(token):
                        appcheck_ref[0] = token
                        break

    threading.Thread(target=refresh_appcheck, daemon=True).start()

    states = [make_state(u["email"]) for u in users]
    for i, user in enumerate(users):
        t = threading.Thread(target=worker, args=(user, states[i], appcheck_ref), daemon=True)
        t.start()

    stop_event = threading.Event()
    page_ref   = [0]

    disp = threading.Thread(
        target=display_loop, args=(states, appcheck_ref, stop_event, page_ref), daemon=True
    )
    disp.start()

    def input_loop():
        total_pages = max(1, (len(states) + PAGE_SIZE - 1) // PAGE_SIZE)
        while not stop_event.is_set():
            try:
                sys.stdin.readline()
                page_ref[0] = (page_ref[0] + 1) % total_pages
            except Exception:
                break

    threading.Thread(target=input_loop, daemon=True).start()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        for s in states:
            s["running"] = False
        stop_event.set()
        print("\n\nBot dihentikan.")


# ── MAIN ─────────────────────────────────────────────────
def main():
    appcheck_ref = [get_appcheck_token()]

    while True:
        print("\033[2J\033[H")
        print("╔══════════════════════════════════╗")
        print("║      BITCOIN BLAST BOT           ║")
        print("╠══════════════════════════════════╣")
        print("║  1. Jalankan Bot                 ║")
        print("║  2. Tambah Akun                  ║")
        print("║  3. Lihat Akun                   ║")
        print("║  4. Hapus Akun                   ║")
        print("║  5. Daftar Akun Baru             ║")
        print("║  6. Keluar                       ║")
        print("╚══════════════════════════════════╝")
        pilih = input("Pilih: ").strip()

        if pilih == "1":
            run_bot()
        elif pilih == "2":
            menu_tambah_akun()
        elif pilih == "3":
            menu_lihat_akun()
        elif pilih == "4":
            menu_hapus_akun()
        elif pilih == "5":
            # Pastikan appcheck tersedia sebelum register
            if not appcheck_ref[0] or not is_token_valid(appcheck_ref[0]):
                print("\n⚙️  Menyiapkan AppCheck token...")
                start_frida_server()
                ensure_appcheck(appcheck_ref)
            menu_daftar_akun(appcheck_ref)
        elif pilih == "6":
            print("Keluar.")
            break

if __name__ == "__main__":
    main()
