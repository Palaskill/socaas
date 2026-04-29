#!/usr/bin/env python3
import sys
import json
import urllib.request
import urllib.error
import uuid

def send_alert():
    try:
        # Read inputs passed by Wazuh
        alert_file = sys.argv[1]
        api_key = sys.argv[2]
        hook_url = sys.argv[3]

        with open(alert_file) as f:
            alert_json = json.load(f)

        # Map Wazuh severity (1-15) to TheHive severity (1-4)
        severity_map = {1:1, 2:1, 3:1, 4:1, 5:2, 6:2, 7:2, 8:3, 9:3, 10:3, 11:4, 12:4, 13:4, 14:4, 15:4}
        wazuh_level = alert_json.get("rule", {}).get("level", 3)
        th_severity = severity_map.get(wazuh_level, 2)

        description = f"**Rule Description:** {alert_json.get('rule', {}).get('description')}\n"
        agent_name = alert_json.get('agent', {}).get('name', 'N/A')
        description += f"**Agent:** {agent_name}\n"
        
        # Add Suricata specific details if they exist
        data_field = alert_json.get('data', {})
        if 'src_ip' in data_field:
            description += f"**Source IP:** {data_field['src_ip']}\n"
        if 'dest_ip' in data_field:
            description += f"**Dest IP:** {data_field['dest_ip']}\n"

        description += f"**Full Log:**\n```json\n{json.dumps(alert_json, indent=2)}\n```"

        alert_data = {
            "type": "Wazuh Alert",
            "source": "Wazuh",
            "sourceRef": str(uuid.uuid4())[:25],
            "title": alert_json.get("rule", {}).get("description", "Unknown Wazuh Alert"),
            "description": description,
            "severity": th_severity,
            "tlp": 2,
            "tags": ["Wazuh"]
        }
        
        groups = alert_json.get("rule", {}).get("groups", [])
        if groups:
            alert_data["tags"].extend(groups)

        req = urllib.request.Request(hook_url + "/api/v1/alert")
        req.add_header('Content-Type', 'application/json')
        req.add_header('Authorization', f'Bearer {api_key}')
        data = json.dumps(alert_data).encode('utf-8')

        with urllib.request.urlopen(req, data=data) as response:
            res = response.read()

    except Exception as e:
        with open('/var/ossec/logs/integrations.log', 'a') as logf:
            logf.write(f"TheHive Integration Error: {str(e)}\n")

if __name__ == "__main__":
    send_alert()
