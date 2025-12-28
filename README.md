# Wazuh 4.14 Microsoft Teams Alert Integration

![Wazuh Teams Integration](images/wazuh-teams.png)

Wazuh is a robust open-source security platform, but it doesn't include native support for Microsoft Teams alerts. This guide walks you through a simple method to send alerts to Microsoft Teams using a custom integration script.

## 🛠️ Prerequisites

🛠️ Prerequisites
- A Microsoft Teams channel with Incoming Webhook URLs (you can configure different webhooks based on alert severity)
- Wazuh 4.14 installed
- Basic Linux shell and Python knowledge

---

# How to Create a Microsoft Teams Incoming Webhook

Creating a Teams webhook is simple:

1. Open Microsoft Teams and navigate to the channel where you want to receive alerts.
2. Click the three dots next to the channel name and select Connectors.
3. Search for Incoming Webhook and click Configure.
4. Provide a name for your webhook and optionally upload an image for the alerts.
5. Copy the generated webhook URL(s) to the `.env` file. Keep it safe, as it is required to send messages to Teams.

---

## 📦 Step 1: Set up Python Virtual Environment in Wazuh

Create a Python virtual environment inside the Wazuh directory (`/var/ossec`) to avoid permission issues and package conflicts.

```bash
mkdir -p /var/ossec/venv
python3 -m venv /var/ossec/venv
source /var/ossec/venv/bin/activate
pip install requests  # or any needed packages
```

## 📁 Step 2: Create Teams Integration Script

Name the script with prefix `custom-`.  
**Location:** `/var/ossec/integrations/custom-teams.py`

```python
#!/var/ossec/venv/bin/python3

import json
import re
import sys
import os
from datetime import datetime, timezone, timedelta
import requests

# ---------------------------
# Configuration
# ---------------------------

ALERT_FILE = "/var/ossec/logs/alerts/alerts.json"
OFFSET_FILE = "/var/ossec/integrations/last_offset_teams.txt"
MAX_ALERT_AGE_HOURS = 24

# Microsoft Teams Webhook URLs
TEAMS_WEBHOOK_CRITICAL = ""  # Level 15+
TEAMS_WEBHOOK_HIGH     = ""  # Level 12-14
TEAMS_WEBHOOK_MEDIUM   = ""  # Level 7-11
TEAMS_WEBHOOK_LOW      = ""  # Level 0-6

# Excluded rule IDs
EXCLUDED_RULES = [] 

# ---------------------------
# Utility Functions
# ---------------------------

def escape_markdown(text):
    """Simple escape for Teams standard Markdown."""
    if not isinstance(text, str):
        text = str(text)
    # Escape basic markdown symbols that might break the layout
    return re.sub(r"([*_~])", r"\\\1", text)

def get_alert_config(level):
    try:
        lvl = int(level)
    except (ValueError, TypeError):
        return None, "777777"

    if lvl >= 15:
        return TEAMS_WEBHOOK_CRITICAL, "FF0000" # Red
    elif 12 <= lvl <= 14:
        return TEAMS_WEBHOOK_HIGH, "E9711C"     # Orange
    elif 7 <= lvl <= 11:
        return TEAMS_WEBHOOK_MEDIUM, "F3D322"   # Yellow
    elif 0 <= lvl <= 6:
        return TEAMS_WEBHOOK_LOW, "0078D4"      # Blue
    else:
        return None, "777777"

def parse_alert_timestamp(timestamp_raw):
    if not timestamp_raw or timestamp_raw == "unknown":
        return None
    try:
        if timestamp_raw.endswith("Z"):
            dt = datetime.fromisoformat(timestamp_raw.replace("Z", "+00:00"))
        elif "+" in timestamp_raw or (timestamp_raw.count("-") > 2 and len(timestamp_raw) > 19):
            dt = datetime.fromisoformat(timestamp_raw)
        else:
            dt = datetime.fromisoformat(timestamp_raw)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None

def is_alert_too_old(alert_dt, max_age_hours=MAX_ALERT_AGE_HOURS):
    if alert_dt is None:
        return False
    alert_utc = alert_dt.astimezone(timezone.utc) if alert_dt.tzinfo else alert_dt.replace(tzinfo=timezone.utc)
    now_utc = datetime.now(timezone.utc)
    return (now_utc - alert_utc) > timedelta(hours=max_age_hours)

def process_alert(alert, skip_old_alerts=False):
    rule_id = alert.get("rule", {}).get("id")
    if rule_id in EXCLUDED_RULES:
        return

    timestamp_raw = alert.get("timestamp")
    alert_dt = parse_alert_timestamp(timestamp_raw)
    
    if skip_old_alerts and is_alert_too_old(alert_dt):
        return

    # Data extraction
    data = alert.get("data", {})
    srcuser = data.get("srcuser") or data.get("dstuser") or "unknown"
    srcip = data.get("srcip", "unknown")
    srcport = data.get("srcport", "unknown")
    agent_name = alert.get("agent", {}).get("name", "unknown")
    alert_level = alert.get("rule", {}).get("level", "unknown")
    description = alert.get("rule", {}).get("description", "No description")
    full_log = alert.get("full_log", "No full log available")

    # Format timestamp
    if alert_dt:
        timestamp = alert_dt.strftime("%Y-%m-%d %H:%M:%S %Z")
    else:
        timestamp = timestamp_raw

    webhook_url, color = get_alert_config(alert_level)
    if not webhook_url:
        return

    # Build the message string exactly as requested
    message = (
        "### 🚨 Wazuh Alert Notification\n\n"
        f"**🧱 Level:** `{alert_level}`\n\n"
        f"**🆔 Rule ID:** `{rule_id}`\n\n"
        f"**📄 Description:**\n```\n{escape_markdown(description)}\n```\n\n"
        f"**🔍 Full Log:**\n```\n{full_log}\n```\n\n"
        f"**🕒 Time:** `{timestamp}`\n\n"
        f"**💻 Agent:** `{escape_markdown(agent_name)}`\n\n"
        f"**👤 User:** `{escape_markdown(srcuser)}`\n\n"
        f"**🌐 Source IP:** `{escape_markdown(srcip)}`"
    )

    # Optional Port
    if srcport != "unknown":
        message += f"\n\n**🚪 Source Port:** `{srcport}`"

    # Vulnerability / CVE Section
    vuln = alert.get("vulnerability", {})
    cve_id = vuln.get("cve", "")
    if cve_id:
        cve_title = vuln.get("title", "")
        cve_url = f"https://cti.wazuh.com/vulnerabilities/cves/{cve_id}"
        message += (
            f"\n\n---\n\n"
            f"**🛡️ CVE:** `{cve_id}`\n\n"
            f"**📄 Details:** {escape_markdown(cve_title)}\n\n"
            f"[🔗 View in CTI]({cve_url})"
        )


    # Prepare Teams Payload
    payload = {
        "@type": "MessageCard",
        "@context": "http://schema.org/extensions",
        "themeColor": color,
        "summary": f"Wazuh Alert: {description}",
        "sections": [{
            "text": message,
            "markdown": True
        }]
    }

    try:
        resp = requests.post(webhook_url, json=payload, timeout=10)
        if resp.status_code != 200:
            print(f"[ERROR] Teams response: {resp.status_code} – {resp.text}")
    except Exception as e:
        print(f"[ERROR] Failed to send to Teams: {e}")

# ---------------------------
# Main Logic (Handles JSONL and single files)
# ---------------------------

def process_single_alert_file(alert_file_path):
    try:
        with open(alert_file_path, "r") as f:
            for line in f:
                line = line.strip()
                if not line: continue
                try:
                    alert = json.loads(line)
                    process_alert(alert, skip_old_alerts=False)
                except json.JSONDecodeError:
                    f.seek(0)
                    alert = json.load(f)
                    process_alert(alert, skip_old_alerts=False)
                    break
    except Exception as e:
        print(f"[ERROR] {e}")

def process_alerts_json_file():
    last_offset = 0
    skip_old_alerts = False
    if os.path.exists(OFFSET_FILE):
        with open(OFFSET_FILE, "r") as f:
            try:
                last_offset = int(f.read().strip())
            except:
                skip_old_alerts = True
    else:
        skip_old_alerts = True

    if not os.path.exists(ALERT_FILE): return

    try:
        with open(ALERT_FILE, "r") as f:
            if last_offset > 0:
                f.seek(last_offset)
            for line in f:
                if not line.strip(): continue
                try:
                    alert = json.loads(line)
                    process_alert(alert, skip_old_alerts=skip_old_alerts)
                except: continue
            
            new_offset = f.tell()
            with open(OFFSET_FILE, "w") as f_offset:
                f_offset.write(str(new_offset))
    except Exception as e:
        print(f"[ERROR] {e}")

def main():
    if len(sys.argv) > 1:
        process_single_alert_file(sys.argv[1])
    else:
        process_alerts_json_file()

if __name__ == "__main__":
    main()
```

## 🔧 Step 3: Create Shell Wrapper Script

Wazuh calls shell scripts, so create a simple wrapper to call the Python script. It should have the same name of the python file without the `.py` extension.
**Location:** `/var/ossec/integrations/custom-teams`

```bash
#!/bin/sh

# Set the virtual environment Python binary
CUSTOM_PYTHON="/var/ossec/venv/bin/python3"

SCRIPT_PATH_NAME="$0"
DIR_NAME="$(cd "$(dirname "${SCRIPT_PATH_NAME}")"; pwd -P)"
SCRIPT_NAME="$(basename "${SCRIPT_PATH_NAME}")"
PYTHON_SCRIPT="${DIR_NAME}/${SCRIPT_NAME}.py"

# Run the integration script using custom Python interpreter
${CUSTOM_PYTHON} "${PYTHON_SCRIPT}" "$@"
```

Make both scripts executable and set proper ownership:

```bash
chmod 750 /var/ossec/integrations/custom-teams*
chown root:wazuh /var/ossec/integrations/custom-teams*
```

## Step 4: Configure Integration in `ossec.conf`

- Ensure that `logall_json` is enabled by setting it to `yes` in your `ossec.conf` file:

```xml
<ossec_config>
  <global>
    <jsonout_output>yes</jsonout_output>
    <alerts_log>yes</alerts_log>
    <logall>yes</logall>
    <logall_json>yes</logall_json>
  </global>
</ossec_config>
```

- Add the integration block in `/var/ossec/etc/ossec.conf`:
- The `<name>` tag value (`custom-teams`) must exactly match the name of your wrapper script.

```xml
<ossec_config>
  <integration>
      <name>custom-teams</name>
      <level>7</level>
      <alert_format>json</alert_format>
  </integration>
</ossec_config>
```

Setting level to `7` means only alerts with level 7 or higher trigger the Teams alert.

---

After making these changes, restart the Wazuh manager to apply them:

```bash
systemctl restart wazuh-manager.service
```

## ✅ Step 5: Test the Integration

Test manually with an alert JSON file:

```bash
/var/ossec/integrations/custom-teams /var/ossec/logs/alerts/alerts.json
```

## Related Projects

- [Wazuh Slack Integration](https://github.com/0xdolan/wazuh-slack-integration) – Send Wazuh alerts to Slack using a similar method.

- [Wazuh Telegram Integration](https://github.com/0xdolan/wazuh-telegram-integration) – Send Wazuh alerts to Telegram using a similar method.

## 🚀 Result

Receive real-time Teams alerts for critical events with detailed, nicely formatted messages, perfect for quick incident response.

If you found this useful or have questions, feel free to comment. Happy monitoring! 👨‍💻📱

---

_Created with ❤️ by [0xdolan](mailto:0xdolan@gmail.com)_
