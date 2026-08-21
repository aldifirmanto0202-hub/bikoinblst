# auth.py
import json
import time
import requests
from pathlib import Path

FIREBASE_API_KEY  = "AIzaSyCbnj6yOAYLoy5XJCSXf4r8h8_v11oLXYA"
SESSION_DIR       = Path("sessions")
SESSION_DIR.mkdir(exist_ok=True)

ACCOUNTS_FILE     = SESSION_DIR / "accounts.json"

FIREBASE_LOGIN_URL   = f"https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key={FIREBASE_API_KEY}"
FIREBASE_REFRESH_URL = f"https://securetoken.googleapis.com/v1/token?key={FIREBASE_API_KEY}"
FIREBASE_REGISTER_URL = f"https://identitytoolkit.googleapis.com/v1/accounts:signUp?key={FIREBASE_API_KEY}"
FIREBASE_CUSTOM_TOKEN_URL = f"https://identitytoolkit.googleapis.com/v1/accounts:signInWithCustomToken?key={FIREBASE_API_KEY}"

BASE_URL = "https://us-central1-loaded-93189.cloudfunctions.net"


# ── ACCOUNTS FILE ────────────────────────────────────────
def load_accounts() -> dict:
    if not ACCOUNTS_FILE.exists():
        return {}
    try:
        return json.loads(ACCOUNTS_FILE.read_text())
    except Exception:
        return {}

def save_accounts(accounts: dict):
    ACCOUNTS_FILE.write_text(json.dumps(accounts, indent=2))

def get_account(email: str) -> dict | None:
    return load_accounts().get(email)

def save_account(email: str, data: dict):
    accounts = load_accounts()
    if email not in accounts:
        accounts[email] = {}
    accounts[email].update(data)
    save_accounts(accounts)

def delete_account(email: str):
    accounts = load_accounts()
    if email in accounts:
        del accounts[email]
        save_accounts(accounts)

def list_accounts() -> list:
    accounts = load_accounts()
    result = []
    for email, data in accounts.items():
        result.append({
            "email":    email,
            "password": data.get("password", ""),
        })
    return result


# ── SESSION ──────────────────────────────────────────────
def load_session(email: str) -> dict | None:
    acc = get_account(email)
    if not acc:
        return None
    if time.time() < acc.get("expires_at", 0) - 60:
        return acc
    return None

def save_session(email: str, payload: dict):
    payload["expires_at"] = time.time() + int(payload.get("expiresIn", 3600))
    save_account(email, payload)

def login(email: str, password: str) -> dict:
    cached = load_session(email)
    if cached and cached.get("idToken"):
        return cached

    resp = requests.post(FIREBASE_LOGIN_URL, json={
        "email":             email,
        "password":          password,
        "returnSecureToken": True
    }, timeout=15)

    if resp.status_code != 200:
        err = resp.json().get("error", {})
        raise RuntimeError(f"Login gagal [{err.get('code')}]: {err.get('message')}")

    data = resp.json()
    session = {
        "email":        email,
        "password":     password,
        "uid":          data["localId"],
        "idToken":      data["idToken"],
        "refreshToken": data["refreshToken"],
        "expiresIn":    data["expiresIn"],
    }
    save_session(email, session)
    return session

def refresh_token(email: str, refresh_token_str: str) -> dict:
    resp = requests.post(FIREBASE_REFRESH_URL, data={
        "grant_type":    "refresh_token",
        "refresh_token": refresh_token_str
    }, timeout=15)

    if resp.status_code != 200:
        raise RuntimeError(f"Refresh token gagal: {resp.text}")

    data    = resp.json()
    acc     = get_account(email) or {}
    session = {
        "email":        email,
        "password":     acc.get("password", ""),
        "uid":          data["user_id"],
        "idToken":      data["id_token"],
        "refreshToken": data["refresh_token"],
        "expiresIn":    data["expires_in"],
    }
    save_session(email, session)
    return session

def get_valid_session(email: str, password: str) -> dict:
    acc = get_account(email)

    if acc and time.time() < acc.get("expires_at", 0) - 60:
        return acc
    if acc and acc.get("refreshToken"):
        try:
            return refresh_token(email, acc["refreshToken"])
        except Exception:
            pass

    return login(email, password)


# ── REGISTER ─────────────────────────────────────────────
def sign_in_limited_account(appcheck: str, fp: dict) -> dict:
    """Buat akun Guest baru — dapat luid + custom token."""
    import uuid, random, string, time
    from crypto import generate_sig

    def _rand_bling_guid(length=28):
        chars = string.ascii_letters + string.digits
        return ''.join(random.choices(chars, k=length))

    data = {
        "advertid":              "00000000-0000-0000-0000-000000000000",
        "advertidtracking":      "False",
        "allowtracking":         "False",
        "android_api_level":     {"@type": "type.googleapis.com/google.protobuf.Int64Value", "value": "30"},
        "android_available_memory": {"@type": "type.googleapis.com/google.protobuf.Int64Value", "value": "2242682880"},
        "android_total_memory":  {"@type": "type.googleapis.com/google.protobuf.Int64Value", "value": "5909716992"},
        "appdeviceguid":         fp["appdeviceguid"],
        "appsetid":              "00000000-0000-0000-0000-000000000000",
        "blingdeviceguid":       fp["blingdeviceguid"],
        "bundleid":              "app.getloaded.bitcoinblast",
        "cell_network_country_iso": "id",
        "cell_network_operator": "51010",
        "cell_network_operator_name": "Telkomsel",
        "cell_network_roaming":  "False",
        "cell_phone_type":       "1",
        "cell_provider_collected": "True",
        "cell_sim_country_iso":  "id",
        "cell_sim_operator":     "51010",
        "cell_sim_operator_name": "TELKOMSEL",
        "cell_sim_state":        "5",
        "client_time":           {"@type": "type.googleapis.com/google.protobuf.Int64Value", "value": "3"},
        "currenttimeutc":        str(time.time() * 1000),
        "game_caps":             {"minigame": "1.0", "fishing": "1.0", "streak": "3.0"},
        "input_buffer":          [],
        "instanceId":            "",
        "language":              "Indonesian",
        "lose_count":            {"@type": "type.googleapis.com/google.protobuf.Int64Value", "value": "0"},
        "net_capability_internet": "True",
        "net_capability_validated": "True",
        "net_metered":           "False",
        "net_transport_cellular": "False",
        "net_transport_collected": "True",
        "net_transport_ethernet": "False",
        "net_transport_vpn":     "False",
        "net_transport_wifi":    "True",
        "platform":              "Android",
        "remote_catalogs":       [],
        "sdkversion":            "2.00",
        "session_ad_count":      {"@type": "type.googleapis.com/google.protobuf.Int64Value", "value": "0"},
        "shake_buffer":          {"small": [
            {"@type": "type.googleapis.com/google.protobuf.Int64Value", "value": "0"},
            {"@type": "type.googleapis.com/google.protobuf.Int64Value", "value": "1"},
            {"@type": "type.googleapis.com/google.protobuf.Int64Value", "value": "1"},
            {"@type": "type.googleapis.com/google.protobuf.Int64Value", "value": "2"},
            {"@type": "type.googleapis.com/google.protobuf.Int64Value", "value": "2"},
        ], "large": [], "medium": [
            {"@type": "type.googleapis.com/google.protobuf.Int64Value", "value": "3"}
        ]},
        "sys_audio":             "True",
        "sys_batteryLevel":      {"@type": "type.googleapis.com/google.protobuf.Int64Value", "value": "67"},
        "sys_batteryStatus":     "Discharging",
        "sys_deviceModel":       "Xiaomi Redmi Note 8 Pro",
        "sys_deviceType":        "Handheld",
        "sys_graphicsDeviceName": "Mali-G76 MC4",
        "sys_gyro":              "True",
        "sys_location":          "True",
        "sys_os":                "Android OS 11 / API-30 (RP1A.200720.011/V12.5.6.0.RGGIDXM)",
        "sys_unityGenuine":      "True",
        "sys_vibration":         "True",
        "timezoneoffset":        "7",
        "usr_notifications":     "True",
        "version":               "3.6.5",
        "win_count":             {"@type": "type.googleapis.com/google.protobuf.Int64Value", "value": "0"},
    }

    # sig dihitung dengan luid kosong dulu — tidak ada uid saat ini
    # pakai string kosong sebagai userId karena Guest belum punya uid
    data["sig"] = generate_sig(data, "")

    resp = requests.post(
        f"{BASE_URL}/blingsdk-signInToLimitedAccount",
        headers={
            "X-Firebase-AppCheck": appcheck,
            "Content-Type":        "application/json; charset=utf-8",
            "User-Agent":          "okhttp/4.12.0",
        },
        json={"data": data},
        timeout=20
    )

    if resp.status_code != 200:
        raise RuntimeError(f"signInToLimitedAccount gagal: {resp.text}")

    result = resp.json().get("result", {})
    if result.get("responseCode") != "SUCCESS":
        raise RuntimeError(f"signInToLimitedAccount error: {result}")

    return {
        "luid":         result["luid"],
        "custom_token": result["token"],
    }

def exchange_custom_token(custom_token: str) -> dict:
    """Tukar custom token Guest → idToken Firebase."""
    resp = requests.post(FIREBASE_CUSTOM_TOKEN_URL, json={
        "token":             custom_token,
        "returnSecureToken": True,
    }, timeout=15)

    if resp.status_code != 200:
        raise RuntimeError(f"Exchange custom token gagal: {resp.text}")

    data = resp.json()
    return {
        "idToken":      data["idToken"],
        "refreshToken": data["refreshToken"],
        "expiresIn":    data["expiresIn"],
    }

def create_firebase_account(email: str, password: str) -> dict:
    """Buat akun email baru di Firebase."""
    resp = requests.post(FIREBASE_REGISTER_URL, json={
        "email":             email,
        "password":          password,
        "returnSecureToken": True,
    }, timeout=15)

    if resp.status_code != 200:
        err = resp.json().get("error", {})
        raise RuntimeError(f"Register Firebase gagal [{err.get('code')}]: {err.get('message')}")

    data = resp.json()
    return {
        "uid":          data["localId"],
        "idToken":      data["idToken"],
        "refreshToken": data["refreshToken"],
        "expiresIn":    data["expiresIn"],
    }

def link_limited_account(email: str, uid: str, luid: str, id_token: str, appcheck: str, fp: dict) -> dict:
    """Link akun Guest (luid) ke akun email baru (uid)."""
    from crypto import generate_sig

    data = {
        "adjustid":              fp.get("adjustid", "0" * 32),
        "advertid":              fp.get("advertid", "00000000-0000-0000-0000-000000000000"),
        "advertidtracking":      "True",
        "allowtracking":         "True",
        "android_api_level":     {"@type": "type.googleapis.com/google.protobuf.Int64Value", "value": "30"},
        "android_available_memory": {"@type": "type.googleapis.com/google.protobuf.Int64Value", "value": "2394185728"},
        "android_total_memory":  {"@type": "type.googleapis.com/google.protobuf.Int64Value", "value": "5909716992"},
        "appdeviceguid":         fp["appdeviceguid"],
        "appsetid":              fp["appsetid"],
        "blingdeviceguid":       fp["blingdeviceguid"],
        "bundleid":              "app.getloaded.bitcoinblast",
        "cell_network_country_iso": "id",
        "cell_network_operator": "51010",
        "cell_network_operator_name": "Telkomsel",
        "cell_network_roaming":  "False",
        "cell_phone_type":       "1",
        "cell_provider_collected": "True",
        "cell_sim_country_iso":  "id",
        "cell_sim_operator":     "51010",
        "cell_sim_operator_name": "TELKOMSEL",
        "cell_sim_state":        "5",
        "client_time":           {"@type": "type.googleapis.com/google.protobuf.Int64Value", "value": "25"},
        "currenttimeutc":        str(time.time() * 1000),
        "game_caps":             {"minigame": "1.0", "fishing": "1.0", "streak": "3.0"},
        "input_buffer":          [],
        "instanceId":            fp.get("instanceId", ""),
        "language":              "Indonesian",
        "lose_count":            {"@type": "type.googleapis.com/google.protobuf.Int64Value", "value": "0"},
        "luid":                  luid,
        "net_capability_internet": "True",
        "net_capability_validated": "True",
        "net_metered":           "False",
        "net_transport_cellular": "False",
        "net_transport_collected": "True",
        "net_transport_ethernet": "False",
        "net_transport_vpn":     "False",
        "net_transport_wifi":    "True",
        "platform":              "Android",
        "play_install_begin_server_ts": "1786993839",
        "play_install_begin_ts": "1786993839",
        "play_install_referrer": "utm_source=google-play&utm_medium=organic",
        "play_install_referrer_fetched": "True",
        "remote_catalogs":       ["catalog_bling-content.bin"],
        "sdkversion":            "2.00",
        "session_ad_count":      {"@type": "type.googleapis.com/google.protobuf.Int64Value", "value": "0"},
        "shake_buffer":          {"small": [], "large": [], "medium": []},
        "sys_audio":             "True",
        "sys_batteryLevel":      {"@type": "type.googleapis.com/google.protobuf.Int64Value", "value": "67"},
        "sys_batteryStatus":     "Discharging",
        "sys_deviceModel":       "Xiaomi Redmi Note 8 Pro",
        "sys_deviceType":        "Handheld",
        "sys_graphicsDeviceName": "Mali-G76 MC4",
        "sys_gyro":              "True",
        "sys_location":          "True",
        "sys_os":                "Android OS 11 / API-30 (RP1A.200720.011/V12.5.6.0.RGGIDXM)",
        "sys_unityGenuine":      "True",
        "sys_vibration":         "True",
        "timezoneoffset":        "7",
        "uid":                   uid,
        "user_pseudo_id":        fp.get("user_pseudo_id", "30f52ffa056559652e0cc41a49ffcdca"),
        "usr_notifications":     "True",
        "utm_medium":            "organic",
        "utm_source":            "google-play",
        "version":               "3.6.5",
        "win_count":             {"@type": "type.googleapis.com/google.protobuf.Int64Value", "value": "0"},
    }

    data["sig"] = generate_sig(data, uid)

    resp = requests.post(
        f"{BASE_URL}/blingsdk-linkLimitedAccount",
        headers={
            "Authorization":             f"Bearer {id_token}",
            "X-Firebase-AppCheck":       appcheck,
            "Firebase-Instance-ID-Token": fp.get("instanceId", ""),
            "Content-Type":              "application/json; charset=utf-8",
            "User-Agent":                "okhttp/4.12.0",
        },
        json={"data": data},
        timeout=20
    )

    if resp.status_code != 200:
        raise RuntimeError(f"linkLimitedAccount gagal: {resp.text}")

    return resp.json().get("result", {})
