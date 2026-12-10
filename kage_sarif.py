import json
import hashlib
from datetime import datetime, timezone

def generate_sarif_report(findings, tool_name="Kage Shadow Auditor"): 
    rules = []
    results = []
    rule_ids = set()
    
    for f in findings:
        rule_id = f.get('ruleId') or f.get('id') or 'KAGE-001'
        if rule_id not in rule_ids:
            rule_ids.add(rule_id)
            rules.append({
                "id": rule_id,
                "name": f.get('name', rule_id),
                "shortDescription": {"text": f.get('message', 'Security finding')}
            })
        
        results.append({
            "ruleId": rule_id,
            "message": {"text": f.get('message', 'Vulnerability detected')},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.get('file', 'unknown.py')},
                    "region": {"startLine": f.get('line', 1)}
                }
            }]
        })
        
    sarif_log = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {
                "driver": {
                    "name": tool_name,
                    "rules": rules
                }
            },
            "results": results
        }]
    }
    return sarif_log
