"""
AWS Security Auditor
--------------------
Audits your AWS account for common security misconfigurations and generates
a visual HTML report.

Services covered:
  - IAM  : MFA, old access keys, overly permissive policies
  - S3   : public buckets, encryption
  - EC2  : security groups open to 0.0.0.0/0
  - RDS  : public instances, encryption
  - CloudTrail : logging enabled, retention

Usage:
  pip install boto3
  python auditor.py [--profile <aws-profile>] [--region <region>]

Requirements:
  AWS credentials configured (env vars, ~/.aws/credentials, or IAM role)
  Minimum IAM permissions: ReadOnlyAccess
"""

import boto3
import json
import argparse
from datetime import datetime, timezone
from pathlib import Path


# ─────────────────────────────────────────────
# SEVERITY LEVELS
# ─────────────────────────────────────────────
CRITICAL = "CRITICAL"
HIGH     = "HIGH"
MEDIUM   = "MEDIUM"
LOW      = "LOW"
OK       = "OK"


# ─────────────────────────────────────────────
# IAM CHECKS
# ─────────────────────────────────────────────
def audit_iam(session):
    findings = []
    iam = session.client("iam")

    # --- Virtual MFA devices ---
    try:
        users = iam.list_users()["Users"]
        mfa_devices = {
            d["UserName"]
            for d in iam.list_virtual_mfa_devices()["VirtualMFADevices"]
            if "User" in d
        }

        for user in users:
            username = user["UserName"]
            if username not in mfa_devices:
                findings.append({
                    "service": "IAM",
                    "check": "MFA not enabled",
                    "resource": username,
                    "severity": HIGH,
                    "detail": f"User '{username}' does not have MFA enabled."
                })
            else:
                findings.append({
                    "service": "IAM",
                    "check": "MFA enabled",
                    "resource": username,
                    "severity": OK,
                    "detail": f"User '{username}' has MFA enabled."
                })
    except Exception as e:
        findings.append({"service": "IAM", "check": "MFA check", "resource": "N/A", "severity": "ERROR", "detail": str(e)})

    # --- Access key age (> 90 days) ---
    try:
        for user in iam.list_users()["Users"]:
            username = user["UserName"]
            keys = iam.list_access_keys(UserName=username)["AccessKeyMetadata"]
            for key in keys:
                if key["Status"] == "Active":
                    age_days = (datetime.now(timezone.utc) - key["CreateDate"]).days
                    if age_days > 90:
                        findings.append({
                            "service": "IAM",
                            "check": "Old access key",
                            "resource": f"{username} / {key['AccessKeyId']}",
                            "severity": MEDIUM,
                            "detail": f"Access key is {age_days} days old (> 90 days). Rotate it."
                        })
                    else:
                        findings.append({
                            "service": "IAM",
                            "check": "Access key age",
                            "resource": f"{username} / {key['AccessKeyId']}",
                            "severity": OK,
                            "detail": f"Access key is {age_days} days old — OK."
                        })
    except Exception as e:
        findings.append({"service": "IAM", "check": "Access key age", "resource": "N/A", "severity": "ERROR", "detail": str(e)})

    # --- Admin policies attached directly to users ---
    try:
        for user in iam.list_users()["Users"]:
            username = user["UserName"]
            attached = iam.list_attached_user_policies(UserName=username)["AttachedPolicies"]
            for policy in attached:
                if "AdministratorAccess" in policy["PolicyName"]:
                    findings.append({
                        "service": "IAM",
                        "check": "AdministratorAccess on user",
                        "resource": username,
                        "severity": CRITICAL,
                        "detail": f"User '{username}' has AdministratorAccess attached directly. Use roles instead."
                    })
    except Exception as e:
        findings.append({"service": "IAM", "check": "Admin policy check", "resource": "N/A", "severity": "ERROR", "detail": str(e)})

    return findings


# ─────────────────────────────────────────────
# S3 CHECKS
# ─────────────────────────────────────────────
def audit_s3(session):
    findings = []
    s3 = session.client("s3")

    try:
        buckets = s3.list_buckets()["Buckets"]
    except Exception as e:
        return [{"service": "S3", "check": "list buckets", "resource": "N/A", "severity": "ERROR", "detail": str(e)}]

    for bucket in buckets:
        name = bucket["Name"]

        # Public access block
        try:
            pub = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
            all_blocked = all([
                pub.get("BlockPublicAcls", False),
                pub.get("IgnorePublicAcls", False),
                pub.get("BlockPublicPolicy", False),
                pub.get("RestrictPublicBuckets", False),
            ])
            if not all_blocked:
                findings.append({
                    "service": "S3",
                    "check": "Public access block",
                    "resource": name,
                    "severity": HIGH,
                    "detail": f"Bucket '{name}' does not have all public access blocks enabled."
                })
            else:
                findings.append({
                    "service": "S3",
                    "check": "Public access block",
                    "resource": name,
                    "severity": OK,
                    "detail": f"Bucket '{name}' has all public access blocks enabled."
                })
        except s3.exceptions.NoSuchPublicAccessBlockConfiguration:
            findings.append({
                "service": "S3",
                "check": "Public access block",
                "resource": name,
                "severity": HIGH,
                "detail": f"Bucket '{name}' has no public access block configuration."
            })
        except Exception as e:
            findings.append({"service": "S3", "check": "Public access block", "resource": name, "severity": "ERROR", "detail": str(e)})

        # Encryption
        try:
            s3.get_bucket_encryption(Bucket=name)
            findings.append({
                "service": "S3",
                "check": "Encryption",
                "resource": name,
                "severity": OK,
                "detail": f"Bucket '{name}' has server-side encryption enabled."
            })
        except s3.exceptions.ClientError as e:
            if "ServerSideEncryptionConfigurationNotFoundError" in str(e):
                findings.append({
                    "service": "S3",
                    "check": "Encryption",
                    "resource": name,
                    "severity": MEDIUM,
                    "detail": f"Bucket '{name}' does not have server-side encryption enabled."
                })
        except Exception as e:
            findings.append({"service": "S3", "check": "Encryption", "resource": name, "severity": "ERROR", "detail": str(e)})

    return findings


# ─────────────────────────────────────────────
# EC2 / SECURITY GROUPS CHECKS
# ─────────────────────────────────────────────
def audit_ec2(session):
    findings = []
    ec2 = session.client("ec2")

    try:
        sgs = ec2.describe_security_groups()["SecurityGroups"]
    except Exception as e:
        return [{"service": "EC2", "check": "Security groups", "resource": "N/A", "severity": "ERROR", "detail": str(e)}]

    dangerous_ports = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL", 27017: "MongoDB"}

    for sg in sgs:
        sg_id   = sg["GroupId"]
        sg_name = sg.get("GroupName", sg_id)

        for rule in sg.get("IpPermissions", []):
            from_port = rule.get("FromPort", 0)
            to_port   = rule.get("ToPort", 65535)
            cidrs     = [r["CidrIp"] for r in rule.get("IpRanges", [])]

            if "0.0.0.0/0" in cidrs or "::/0" in [r.get("CidrIpv6") for r in rule.get("Ipv6Ranges", [])]:
                # Check for dangerous ports
                for port, label in dangerous_ports.items():
                    if from_port <= port <= to_port:
                        findings.append({
                            "service": "EC2",
                            "check": f"Port {port} ({label}) open to world",
                            "resource": f"{sg_name} ({sg_id})",
                            "severity": CRITICAL,
                            "detail": f"Security group '{sg_name}' allows {label} (port {port}) from 0.0.0.0/0."
                        })

                # All traffic open
                if rule.get("IpProtocol") == "-1":
                    findings.append({
                        "service": "EC2",
                        "check": "All traffic open to world",
                        "resource": f"{sg_name} ({sg_id})",
                        "severity": CRITICAL,
                        "detail": f"Security group '{sg_name}' allows ALL traffic from 0.0.0.0/0."
                    })
                elif from_port == 80 or from_port == 443:
                    findings.append({
                        "service": "EC2",
                        "check": f"Port {from_port} open to world",
                        "resource": f"{sg_name} ({sg_id})",
                        "severity": OK,
                        "detail": f"Security group '{sg_name}' allows port {from_port} from 0.0.0.0/0 — expected for web."
                    })

    return findings


# ─────────────────────────────────────────────
# RDS CHECKS
# ─────────────────────────────────────────────
def audit_rds(session):
    findings = []
    rds = session.client("rds")

    try:
        instances = rds.describe_db_instances()["DBInstances"]
    except Exception as e:
        return [{"service": "RDS", "check": "list instances", "resource": "N/A", "severity": "ERROR", "detail": str(e)}]

    for db in instances:
        db_id = db["DBInstanceIdentifier"]

        # Publicly accessible
        if db.get("PubliclyAccessible", False):
            findings.append({
                "service": "RDS",
                "check": "Publicly accessible",
                "resource": db_id,
                "severity": HIGH,
                "detail": f"RDS instance '{db_id}' is publicly accessible. Restrict to VPC only."
            })
        else:
            findings.append({
                "service": "RDS",
                "check": "Publicly accessible",
                "resource": db_id,
                "severity": OK,
                "detail": f"RDS instance '{db_id}' is not publicly accessible — OK."
            })

        # Encryption
        if not db.get("StorageEncrypted", False):
            findings.append({
                "service": "RDS",
                "check": "Storage encryption",
                "resource": db_id,
                "severity": HIGH,
                "detail": f"RDS instance '{db_id}' does not have storage encryption enabled."
            })
        else:
            findings.append({
                "service": "RDS",
                "check": "Storage encryption",
                "resource": db_id,
                "severity": OK,
                "detail": f"RDS instance '{db_id}' has storage encryption enabled — OK."
            })

        # Automated backups
        if db.get("BackupRetentionPeriod", 0) == 0:
            findings.append({
                "service": "RDS",
                "check": "Automated backups",
                "resource": db_id,
                "severity": MEDIUM,
                "detail": f"RDS instance '{db_id}' has automated backups disabled."
            })
        else:
            findings.append({
                "service": "RDS",
                "check": "Automated backups",
                "resource": db_id,
                "severity": OK,
                "detail": f"RDS instance '{db_id}' has backups enabled ({db['BackupRetentionPeriod']} days)."
            })

    return findings


# ─────────────────────────────────────────────
# CLOUDTRAIL CHECKS
# ─────────────────────────────────────────────
def audit_cloudtrail(session):
    findings = []
    ct = session.client("cloudtrail")

    try:
        trails = ct.describe_trails(includeShadowTrails=False)["trailList"]
    except Exception as e:
        return [{"service": "CloudTrail", "check": "list trails", "resource": "N/A", "severity": "ERROR", "detail": str(e)}]

    if not trails:
        findings.append({
            "service": "CloudTrail",
            "check": "Trail exists",
            "resource": "N/A",
            "severity": CRITICAL,
            "detail": "No CloudTrail trail found in this region. All API calls are unlogged."
        })
        return findings

    for trail in trails:
        trail_name = trail["Name"]

        # Logging enabled
        try:
            status = ct.get_trail_status(Name=trail["TrailARN"])
            if not status.get("IsLogging", False):
                findings.append({
                    "service": "CloudTrail",
                    "check": "Logging enabled",
                    "resource": trail_name,
                    "severity": CRITICAL,
                    "detail": f"Trail '{trail_name}' exists but logging is DISABLED."
                })
            else:
                findings.append({
                    "service": "CloudTrail",
                    "check": "Logging enabled",
                    "resource": trail_name,
                    "severity": OK,
                    "detail": f"Trail '{trail_name}' is actively logging."
                })
        except Exception as e:
            findings.append({"service": "CloudTrail", "check": "Trail status", "resource": trail_name, "severity": "ERROR", "detail": str(e)})

        # Log file validation
        if not trail.get("LogFileValidationEnabled", False):
            findings.append({
                "service": "CloudTrail",
                "check": "Log file validation",
                "resource": trail_name,
                "severity": MEDIUM,
                "detail": f"Trail '{trail_name}' does not have log file validation enabled."
            })
        else:
            findings.append({
                "service": "CloudTrail",
                "check": "Log file validation",
                "resource": trail_name,
                "severity": OK,
                "detail": f"Trail '{trail_name}' has log file validation enabled."
            })

        # Multi-region
        if not trail.get("IsMultiRegionTrail", False):
            findings.append({
                "service": "CloudTrail",
                "check": "Multi-region trail",
                "resource": trail_name,
                "severity": MEDIUM,
                "detail": f"Trail '{trail_name}' is not a multi-region trail. Activity in other regions won't be logged."
            })
        else:
            findings.append({
                "service": "CloudTrail",
                "check": "Multi-region trail",
                "resource": trail_name,
                "severity": OK,
                "detail": f"Trail '{trail_name}' covers all regions."
            })

    return findings


# ─────────────────────────────────────────────
# HTML REPORT GENERATOR
# ─────────────────────────────────────────────
def generate_html_report(all_findings, account_id, region, output_path):
    severity_order = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, OK: 4, "ERROR": 5}
    severity_color = {
        CRITICAL: "#ff4757",
        HIGH:     "#ff6b35",
        MEDIUM:   "#ffa502",
        LOW:      "#eccc68",
        OK:       "#2ed573",
        "ERROR":  "#a4b0be"
    }
    severity_bg = {
        CRITICAL: "rgba(255,71,87,0.12)",
        HIGH:     "rgba(255,107,53,0.12)",
        MEDIUM:   "rgba(255,165,2,0.12)",
        LOW:      "rgba(236,204,104,0.12)",
        OK:       "rgba(46,213,115,0.12)",
        "ERROR":  "rgba(164,176,190,0.12)"
    }

    # Stats
    stats = {s: 0 for s in [CRITICAL, HIGH, MEDIUM, LOW, OK, "ERROR"]}
    for f in all_findings:
        stats[f["severity"]] = stats.get(f["severity"], 0) + 1

    total = len(all_findings)
    issues = stats[CRITICAL] + stats[HIGH] + stats[MEDIUM]

    # Score (simple)
    if total == 0:
        score = 100
    else:
        score = max(0, 100 - (stats[CRITICAL] * 20) - (stats[HIGH] * 10) - (stats[MEDIUM] * 5))

    score_color = "#2ed573" if score >= 80 else "#ffa502" if score >= 50 else "#ff4757"

    # Sort findings
    sorted_findings = sorted(all_findings, key=lambda x: severity_order.get(x["severity"], 99))

    # Build rows
    rows_html = ""
    for f in sorted_findings:
        sev = f["severity"]
        color = severity_color.get(sev, "#fff")
        bg    = severity_bg.get(sev, "transparent")
        rows_html += f"""
        <tr style="background:{bg}">
            <td><span class="badge" style="background:{color}20;color:{color};border:1px solid {color}40">{sev}</span></td>
            <td><span class="service-tag">{f['service']}</span></td>
            <td>{f['check']}</td>
            <td class="resource">{f['resource']}</td>
            <td class="detail">{f['detail']}</td>
        </tr>"""

    # Services summary cards
    services = ["IAM", "S3", "EC2", "RDS", "CloudTrail"]
    service_cards = ""
    for svc in services:
        svc_findings = [f for f in all_findings if f["service"] == svc]
        svc_issues = sum(1 for f in svc_findings if f["severity"] in [CRITICAL, HIGH, MEDIUM])
        svc_ok     = sum(1 for f in svc_findings if f["severity"] == OK)
        worst = CRITICAL if any(f["severity"] == CRITICAL for f in svc_findings) \
               else HIGH if any(f["severity"] == HIGH for f in svc_findings) \
               else MEDIUM if any(f["severity"] == MEDIUM for f in svc_findings) \
               else OK
        card_color = severity_color.get(worst, "#2ed573")
        service_cards += f"""
        <div class="service-card" style="border-top:3px solid {card_color}">
            <div class="service-name">{svc}</div>
            <div class="service-stats">
                <span style="color:{card_color}">{svc_issues} issue{'s' if svc_issues != 1 else ''}</span>
                <span style="color:#2ed573">{svc_ok} OK</span>
            </div>
            <div class="service-total">{len(svc_findings)} checks</div>
        </div>"""

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>AWS Security Audit Report</title>
<link href="https://fonts.googleapis.com/css2?family=Space+Mono:wght@400;700&family=DM+Sans:wght@300;400;500;600&display=swap" rel="stylesheet">
<style>
  :root {{
    --bg:       #0a0e1a;
    --surface:  #111827;
    --border:   #1f2937;
    --text:     #e2e8f0;
    --muted:    #6b7280;
    --critical: #ff4757;
    --high:     #ff6b35;
    --medium:   #ffa502;
    --ok:       #2ed573;
    --accent:   #6366f1;
  }}

  * {{ margin:0; padding:0; box-sizing:border-box; }}

  body {{
    background: var(--bg);
    color: var(--text);
    font-family: 'DM Sans', sans-serif;
    font-size: 14px;
    line-height: 1.6;
  }}

  /* HEADER */
  .header {{
    background: linear-gradient(135deg, #0f172a 0%, #1e1b4b 50%, #0f172a 100%);
    border-bottom: 1px solid var(--border);
    padding: 40px 48px;
    position: relative;
    overflow: hidden;
  }}
  .header::before {{
    content: '';
    position: absolute;
    top: -50%;
    left: -10%;
    width: 400px;
    height: 400px;
    background: radial-gradient(circle, rgba(99,102,241,0.15) 0%, transparent 70%);
    pointer-events: none;
  }}
  .header-top {{
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    flex-wrap: wrap;
    gap: 24px;
  }}
  .header h1 {{
    font-family: 'Space Mono', monospace;
    font-size: 28px;
    font-weight: 700;
    letter-spacing: -0.5px;
    color: #fff;
  }}
  .header h1 span {{ color: var(--accent); }}
  .header-meta {{
    font-family: 'Space Mono', monospace;
    font-size: 11px;
    color: var(--muted);
    line-height: 2;
    text-align: right;
  }}
  .header-meta strong {{ color: var(--text); }}

  /* SCORE */
  .score-section {{
    display: flex;
    align-items: center;
    gap: 16px;
    margin-top: 32px;
  }}
  .score-circle {{
    width: 80px;
    height: 80px;
    border-radius: 50%;
    border: 3px solid {score_color};
    display: flex;
    align-items: center;
    justify-content: center;
    flex-direction: column;
    background: {score_color}15;
    flex-shrink: 0;
  }}
  .score-number {{
    font-family: 'Space Mono', monospace;
    font-size: 22px;
    font-weight: 700;
    color: {score_color};
    line-height: 1;
  }}
  .score-label {{
    font-size: 9px;
    color: var(--muted);
    text-transform: uppercase;
    letter-spacing: 1px;
  }}
  .score-desc {{ color: var(--muted); font-size: 13px; }}
  .score-desc strong {{ color: var(--text); font-size: 15px; }}

  /* MAIN */
  .main {{ padding: 40px 48px; max-width: 1400px; margin: 0 auto; }}

  /* STAT CARDS */
  .stats-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(130px, 1fr));
    gap: 16px;
    margin-bottom: 40px;
  }}
  .stat-card {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 20px 16px;
    text-align: center;
  }}
  .stat-number {{
    font-family: 'Space Mono', monospace;
    font-size: 32px;
    font-weight: 700;
    line-height: 1;
    margin-bottom: 6px;
  }}
  .stat-label {{
    font-size: 11px;
    color: var(--muted);
    text-transform: uppercase;
    letter-spacing: 1px;
  }}

  /* SERVICE CARDS */
  .section-title {{
    font-family: 'Space Mono', monospace;
    font-size: 12px;
    text-transform: uppercase;
    letter-spacing: 2px;
    color: var(--muted);
    margin-bottom: 16px;
  }}
  .services-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
    gap: 16px;
    margin-bottom: 40px;
  }}
  .service-card {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 20px;
  }}
  .service-name {{
    font-family: 'Space Mono', monospace;
    font-size: 14px;
    font-weight: 700;
    margin-bottom: 10px;
    color: #fff;
  }}
  .service-stats {{
    display: flex;
    gap: 12px;
    font-size: 13px;
    font-weight: 600;
    margin-bottom: 6px;
  }}
  .service-total {{
    font-size: 11px;
    color: var(--muted);
  }}

  /* TABLE */
  .table-wrapper {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 16px;
    overflow: hidden;
  }}
  .table-header {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 20px 24px;
    border-bottom: 1px solid var(--border);
  }}
  .table-title {{
    font-family: 'Space Mono', monospace;
    font-size: 13px;
    font-weight: 700;
    color: #fff;
  }}
  .table-count {{
    font-size: 12px;
    color: var(--muted);
    background: var(--border);
    padding: 4px 10px;
    border-radius: 20px;
  }}

  table {{
    width: 100%;
    border-collapse: collapse;
  }}
  thead th {{
    padding: 12px 16px;
    text-align: left;
    font-family: 'Space Mono', monospace;
    font-size: 10px;
    text-transform: uppercase;
    letter-spacing: 1.5px;
    color: var(--muted);
    background: #0d1117;
    border-bottom: 1px solid var(--border);
  }}
  tbody tr {{
    border-bottom: 1px solid var(--border)30;
    transition: background 0.15s;
  }}
  tbody tr:last-child {{ border-bottom: none; }}
  tbody tr:hover {{ background: rgba(255,255,255,0.02) !important; }}
  td {{
    padding: 12px 16px;
    vertical-align: top;
  }}
  .badge {{
    display: inline-block;
    padding: 3px 10px;
    border-radius: 20px;
    font-family: 'Space Mono', monospace;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.5px;
    white-space: nowrap;
  }}
  .service-tag {{
    display: inline-block;
    padding: 2px 8px;
    border-radius: 6px;
    background: var(--accent)20;
    color: var(--accent);
    font-family: 'Space Mono', monospace;
    font-size: 10px;
    border: 1px solid var(--accent)30;
  }}
  .resource {{
    font-family: 'Space Mono', monospace;
    font-size: 11px;
    color: var(--muted);
    max-width: 200px;
    word-break: break-all;
  }}
  .detail {{
    color: #94a3b8;
    font-size: 13px;
    max-width: 380px;
  }}

  /* FOOTER */
  .footer {{
    text-align: center;
    padding: 32px;
    color: var(--muted);
    font-size: 12px;
    border-top: 1px solid var(--border);
    font-family: 'Space Mono', monospace;
  }}
  .footer a {{ color: var(--accent); text-decoration: none; }}

  @media (max-width: 768px) {{
    .header, .main {{ padding: 24px 20px; }}
    .header-meta {{ text-align: left; }}
    table {{ font-size: 12px; }}
    .detail, .resource {{ max-width: 160px; }}
  }}
</style>
</head>
<body>

<div class="header">
  <div class="header-top">
    <div>
      <h1>AWS <span>Security</span> Audit</h1>
      <p style="color:var(--muted);margin-top:6px;font-size:13px">Automated security posture assessment</p>
    </div>
    <div class="header-meta">
      <div>Account &nbsp;<strong>{account_id}</strong></div>
      <div>Region &nbsp;&nbsp;<strong>{region}</strong></div>
      <div>Date &nbsp;&nbsp;&nbsp;&nbsp;<strong>{now}</strong></div>
    </div>
  </div>
  <div class="score-section">
    <div class="score-circle">
      <div class="score-number">{score}</div>
      <div class="score-label">Score</div>
    </div>
    <div class="score-desc">
      <strong>{total} checks performed</strong><br>
      {issues} issue{'s' if issues != 1 else ''} found &nbsp;·&nbsp;
      {stats[CRITICAL]} critical &nbsp;·&nbsp;
      {stats[HIGH]} high &nbsp;·&nbsp;
      {stats[MEDIUM]} medium
    </div>
  </div>
</div>

<div class="main">

  <div class="stats-grid">
    <div class="stat-card">
      <div class="stat-number" style="color:var(--critical)">{stats[CRITICAL]}</div>
      <div class="stat-label">Critical</div>
    </div>
    <div class="stat-card">
      <div class="stat-number" style="color:var(--high)">{stats[HIGH]}</div>
      <div class="stat-label">High</div>
    </div>
    <div class="stat-card">
      <div class="stat-number" style="color:var(--medium)">{stats[MEDIUM]}</div>
      <div class="stat-label">Medium</div>
    </div>
    <div class="stat-card">
      <div class="stat-number" style="color:var(--ok)">{stats[OK]}</div>
      <div class="stat-label">Passed</div>
    </div>
    <div class="stat-card">
      <div class="stat-number" style="color:var(--muted)">{total}</div>
      <div class="stat-label">Total Checks</div>
    </div>
  </div>

  <p class="section-title">Services overview</p>
  <div class="services-grid">
    {service_cards}
  </div>

  <div class="table-wrapper">
    <div class="table-header">
      <div class="table-title">// Findings</div>
      <div class="table-count">{total} results</div>
    </div>
    <table>
      <thead>
        <tr>
          <th>Severity</th>
          <th>Service</th>
          <th>Check</th>
          <th>Resource</th>
          <th>Detail</th>
        </tr>
      </thead>
      <tbody>
        {rows_html}
      </tbody>
    </table>
  </div>

</div>

<div class="footer">
  Generated by <a href="https://github.com/fantakone/aws-security-auditor">aws-security-auditor</a>
  &nbsp;·&nbsp; Fanta Koné &nbsp;·&nbsp; <a href="https://fantakone.com">fantakone.com</a>
</div>

</body>
</html>"""

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)

    print(f"✅ HTML report saved → {output_path}")


# ─────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(description="AWS Security Auditor")
    parser.add_argument("--profile", default=None, help="AWS CLI profile name")
    parser.add_argument("--region",  default="eu-west-3", help="AWS region (default: eu-west-3)")
    parser.add_argument("--output",  default="aws-security-report.html", help="Output HTML file")
    args = parser.parse_args()

    print("🔍 AWS Security Auditor starting...")
    print(f"   Region  : {args.region}")
    print(f"   Profile : {args.profile or 'default'}")
    print()

    session = boto3.Session(profile_name=args.profile, region_name=args.region)

    # Get account ID
    try:
        account_id = session.client("sts").get_caller_identity()["Account"]
        print(f"   Account : {account_id}")
    except Exception as e:
        print(f"❌ Could not get account ID: {e}")
        account_id = "Unknown"

    all_findings = []

    checks = [
        ("IAM",         audit_iam),
        ("S3",          audit_s3),
        ("EC2",         audit_ec2),
        ("RDS",         audit_rds),
        ("CloudTrail",  audit_cloudtrail),
    ]

    for name, fn in checks:
        print(f"   Checking {name}...", end=" ")
        findings = fn(session)
        all_findings.extend(findings)
        issues = sum(1 for f in findings if f["severity"] not in [OK, "ERROR"])
        print(f"{'⚠️  ' + str(issues) + ' issue(s)' if issues else '✅ OK'}")

    print()

    # Save JSON
    json_path = args.output.replace(".html", ".json")
    with open(json_path, "w") as f:
        json.dump(all_findings, f, indent=2, default=str)
    print(f"📄 JSON results saved → {json_path}")

    # Generate HTML
    generate_html_report(all_findings, account_id, args.region, args.output)

    # Summary
    critical = sum(1 for f in all_findings if f["severity"] == CRITICAL)
    high     = sum(1 for f in all_findings if f["severity"] == HIGH)
    medium   = sum(1 for f in all_findings if f["severity"] == MEDIUM)

    print()
    print("─" * 50)
    print(f"  CRITICAL : {critical}")
    print(f"  HIGH     : {high}")
    print(f"  MEDIUM   : {medium}")
    print(f"  Total    : {len(all_findings)} checks")
    print("─" * 50)


if __name__ == "__main__":
    main()
