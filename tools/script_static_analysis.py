import os
import re
import json
import sys
import subprocess

def defuse_ioc(text):
    """
    Safely defuses URLs, IPs, and domains to prevent accidental analyst execution/clicking.
    e.g., http://malicious.com -> hxxp://malicious[.]com
    """
    # 1. Defuse URLs
    def_url = re.sub(r'(https?|ftp)://', r'\1xxps://', text, flags=re.IGNORECASE)
    # 2. Defuse periods in domains/IPs (only in standard domain formats to not break code dots)
    # A simple replacement helper for common URLs/domains
    return def_url.replace(".", "[.]")

def extract_iocs(content):
    """
    Extracts defused URLs, domains, and IP addresses from script code.
    """
    raw_urls = re.findall(r'(?:https?|ftp)://[\w\-\.\/]+', content, re.IGNORECASE)
    raw_ips = re.findall(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', content)
    
    # Simple domain parser from URLs
    raw_domains = []
    for url in raw_urls:
        match = re.search(r'(?:https?|ftp)://([\w\-\.]+)', url, re.IGNORECASE)
        if match:
            raw_domains.append(match.group(1))

    # Defuse all extracted entries
    iocs = {
        "urls": list(set([defuse_ioc(u) for u in raw_urls])),
        "ips": list(set([defuse_ioc(i) for i in raw_ips])),
        "domains": list(set([defuse_ioc(d) for d in raw_domains if not re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', d)]))
    }
    return iocs

def analyze_script(file_path, report_path, hashes):
    """
    Main triage handler for JS, JSE, VBS, and Python files.
    Writes telemetry analysis to scriptAnalysis.json in the report folder.
    """
    report_folder = os.path.dirname(report_path)
    filename = os.path.basename(file_path)
    file_size = os.path.getsize(file_path)
    
    # Read original script content
    try:
        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
            raw_content = f.read()
    except Exception as e:
        print(f"[-] Failed to read script file {filename}: {e}")
        return False

    script_type = "unknown"
    ext = os.path.splitext(filename.lower())[1]
    
    if ext == ".py":
        script_type = "python"
    elif ext in [".js", ".jse"]:
        script_type = "javascript"
    elif ext == ".vbs":
        script_type = "vbscript"

    formatted_content = raw_content
    original_encoded = False
    behavior_flags = []
    bandit_findings = []
    risk_score = 0

    # 1. Analyze by script type
    if script_type == "python":
        # Check Python metrics
        loc = len(raw_content.splitlines())
        
        # Look for imports and functions
        imports = re.findall(r'^\s*(?:import|from)\s+([\w\-\.]+)', raw_content, re.MULTILINE)
        functions = re.findall(r'^\s*def\s+([\w_]+)\(', raw_content, re.MULTILINE)
        
        # High risk indicators
        if "subprocess" in raw_content or "os.system" in raw_content or "os.popen" in raw_content:
            behavior_flags.append({
                "name": "External Command Spawning",
                "description": "Uses subprocess, system, or popen to run OS shell commands.",
                "severity": "HIGH"
            })
            risk_score += 40
        if "requests" in raw_content or "urllib" in raw_content or "socket" in raw_content:
            behavior_flags.append({
                "name": "Network Communications",
                "description": "Imports HTTP/network library capable of remote call activities.",
                "severity": "MEDIUM"
            })
            risk_score += 20
        if "eval(" in raw_content or "exec(" in raw_content:
            behavior_flags.append({
                "name": "Dynamic Code Evaluation",
                "description": "Uses eval() or exec() to evaluate strings dynamically.",
                "severity": "HIGH"
            })
            risk_score += 30

        # Execute Bandit security linter via subprocess
        try:
            # Output format: JSON
            cmd = [sys.executable, "-m", "bandit", "-f", "json", "-q", file_path]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            if res.stdout.strip():
                bandit_data = json.loads(res.stdout)
                for issue in bandit_data.get("results", []):
                    bandit_findings.append({
                        "test_id": issue.get("test_id", "N/A"),
                        "issue_text": issue.get("issue_text", ""),
                        "severity": issue.get("issue_severity", "LOW"),
                        "confidence": issue.get("issue_confidence", "LOW"),
                        "line": issue.get("line_number", 0)
                    })
                    # Add to risk score
                    sev = issue.get("issue_severity", "LOW").upper()
                    if sev == "HIGH": risk_score += 15
                    elif sev == "MEDIUM": risk_score += 5
        except subprocess.TimeoutExpired as b_timeout:
            print(f"    [!] WARNING: Bandit SAST scan timed out after 30 seconds. Proceeding to next task...")
        except Exception as b_err:
            print(f"[-] Bandit linter execution failed: {b_err}")

    elif script_type == "javascript":
        # Check JSE encoding
        if raw_content.strip().startswith("#@~^"):
            original_encoded = True
            behavior_flags.append({
                "name": "Encoded Microsoft JScript (JSE)",
                "description": "Script uses Microsoft Script Encoder obfuscation envelope.",
                "severity": "MEDIUM"
            })
            risk_score += 15
            
        # Run jsbeautifier to format
        try:
            import jsbeautifier
            formatted_content = jsbeautifier.beautify(raw_content)
        except Exception as jb_err:
            print(f"[-] jsbeautifier failed: {jb_err}")
            
        # Scan JavaScript/JScript indicators
        if "ActiveXObject" in formatted_content:
            behavior_flags.append({
                "name": "COM ActiveX Object Creation",
                "description": "Accesses Windows system COM interfaces (often used in malicious downloaders).",
                "severity": "HIGH"
            })
            risk_score += 35
        if "WScript.Shell" in formatted_content or "Shell.Application" in formatted_content:
            behavior_flags.append({
                "name": "Windows Script Host Execution",
                "description": "Instantiates WScript.Shell or Shell.Application COM interface to execute programs.",
                "severity": "HIGH"
            })
            risk_score += 40
        if "eval(" in formatted_content or "Function(" in formatted_content:
            behavior_flags.append({
                "name": "Dynamic Eval Activity",
                "description": "Invokes dynamic javascript evaluation libraries.",
                "severity": "HIGH"
            })
            risk_score += 25
        if "XMLHTTP" in formatted_content or "MSXML" in formatted_content or "HTTP" in formatted_content:
            behavior_flags.append({
                "name": "XMLHTTP Remote Request",
                "description": "Uses MSXML2.XMLHTTP or similar object to download/push remote files.",
                "severity": "HIGH"
            })
            risk_score += 30

    elif script_type == "vbscript":
        # Scan VBScript indicators
        if "CreateObject" in raw_content or "GetObject" in raw_content:
            behavior_flags.append({
                "name": "ActiveX COM Creation",
                "description": "Instantiates external system and application COM library objects.",
                "severity": "MEDIUM"
            })
            risk_score += 20
        if "WScript.Shell" in raw_content:
            behavior_flags.append({
                "name": "Shell Spawn",
                "description": "References Windows Script Host Shell COM helper for operating system shell executions.",
                "severity": "HIGH"
            })
            risk_score += 45
        if "Shell.Execute" in raw_content or "Run" in raw_content or "Exec" in raw_content:
            behavior_flags.append({
                "name": "Command Spawn Attempt",
                "description": "Uses Run, Exec, or Execute COM wrappers to trigger shell executions.",
                "severity": "HIGH"
            })
            risk_score += 40
        if "Eval" in raw_content or "ExecuteGlobal" in raw_content or "Execute" in raw_content:
            behavior_flags.append({
                "name": "Dynamic Script Evaluation",
                "description": "Runs scripts dynamically via Eval, Execute, or ExecuteGlobal statement functions.",
                "severity": "HIGH"
            })
            risk_score += 30

    # Clean up and normalize risk score
    risk_score = min(100, max(0, risk_score))
    
    # Extract IOCs
    iocs = extract_iocs(formatted_content)
    if iocs["urls"] or iocs["ips"]:
        behavior_flags.append({
            "name": "Suspicious IOCs Detected",
            "description": "Script contains hardcoded URL or IP patterns.",
            "severity": "MEDIUM"
        })
        risk_score = min(100, risk_score + 15)

    # Save to scriptAnalysis.json
    analysis_data = {
        "is_script": True,
        "script_type": script_type,
        "file_name": filename,
        "file_size": file_size,
        "detected_risk_score": risk_score,
        "original_encoded": original_encoded,
        "behavior_flags": behavior_flags,
        "bandit_findings": bandit_findings,
        "extracted_iocs": iocs,
        "script_content": formatted_content
    }

    # Write plain-text staticAnalysis.txt for standard dashboard tab backward compatibility
    try:
        with open(report_path, "w", encoding="utf-8") as rf:
            rf.write("=== SCRIPT STATIC ANALYSIS REPORT ===\n\n")
            rf.write("--- SUMMARY ---\n")
            rf.write(f"File Type: Script File ({script_type.upper()})\n")
            rf.write(f"MD5:       {hashes.get('md5')}\n")
            rf.write(f"SHA-1:     {hashes.get('sha1')}\n")
            rf.write(f"SHA-256:   {hashes.get('sha256')}\n")
            rf.write(f"Size:      {file_size} bytes\n\n")
            
            if behavior_flags:
                rf.write("--- BEHAVIOR FLAGS & RISK INDICATORS ---\n")
                for flag in behavior_flags:
                    rf.write(f"[{flag['severity']}] {flag['name']}: {flag['description']}\n")
                rf.write("\n")
                
            if iocs["urls"] or iocs["ips"] or iocs["domains"]:
                rf.write("--- EXTRACTED IOCS ---\n")
                if iocs["urls"]:
                    rf.write(f"URLs: \n  - " + "\n  - ".join(iocs["urls"]) + "\n")
                if iocs["ips"]:
                    rf.write(f"IPs: \n  - " + "\n  - ".join(iocs["ips"]) + "\n")
                if iocs["domains"]:
                    rf.write(f"Domains: \n  - " + "\n  - ".join(iocs["domains"]) + "\n")
    except Exception as re_err:
        print(f"[-] Failed to write script staticAnalysis.txt: {re_err}")

    json_path = os.path.join(report_folder, "scriptAnalysis.json")
    try:
        with open(json_path, "w", encoding="utf-8") as jf:
            json.dump(analysis_data, jf, indent=2)
        print(f"[+] Script Analysis JSON saved to: {json_path}")
        return True
    except Exception as e:
        print(f"[-] Failed to save scriptAnalysis.json: {e}")
        return False
