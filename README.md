# 🔐 AWS Security Auditor

> Automated AWS security posture assessment — generates a visual HTML report covering IAM, S3, EC2, RDS and CloudTrail.

---

## Overview

A lightweight Python script that audits your AWS account for common security misconfigurations and produces a dark-themed HTML dashboard with severity scoring.

**Checks covered:**

| Service | Checks |
|---|---|
| **IAM** | MFA enabled, access key age (> 90 days), AdministratorAccess on users |
| **S3** | Public access block, server-side encryption |
| **EC2** | Security groups open to `0.0.0.0/0` (SSH, RDP, MySQL, all traffic) |
| **RDS** | Publicly accessible instances, storage encryption, automated backups |
| **CloudTrail** | Trail exists, logging enabled, log file validation, multi-region |

---

## Quick Start

```bash
# Clone the repo
git clone https://github.com/fantakone/aws-security-auditor
cd aws-security-auditor

# Install dependency
pip install -r requirements.txt

# Run with your default AWS profile
python auditor.py

# Run with a specific profile and region
python auditor.py --profile my-profile --region eu-west-1

# Custom output file
python auditor.py --output my-report.html
```

**Requirements:** AWS credentials configured with at minimum `ReadOnlyAccess`.

---

## Output

The script generates two files:
- `aws-security-report.html` — visual dashboard with severity scoring
- `aws-security-report.json` — raw findings for integration with other tools

### Report preview

The HTML report includes:
- **Security score** (0–100) based on findings
- **Stats cards** — Critical / High / Medium / Passed counts
- **Per-service overview** — instant status per AWS service
- **Findings table** — sorted by severity, with resource and remediation detail

---

## Severity Levels

| Level | Description |
|---|---|
| 🔴 CRITICAL | Immediate action required (e.g. SSH open to world, no CloudTrail) |
| 🟠 HIGH | Significant risk (e.g. public S3 bucket, no MFA) |
| 🟡 MEDIUM | Should be fixed (e.g. old access keys, no encryption) |
| 🟢 OK | Check passed |

---

## IAM Permissions Required

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "iam:ListUsers",
        "iam:ListVirtualMFADevices",
        "iam:ListAccessKeys",
        "iam:ListAttachedUserPolicies",
        "s3:ListAllMyBuckets",
        "s3:GetPublicAccessBlock",
        "s3:GetBucketEncryption",
        "ec2:DescribeSecurityGroups",
        "rds:DescribeDBInstances",
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetTrailStatus",
        "sts:GetCallerIdentity"
      ],
      "Resource": "*"
    }
  ]
}
```

---

## Author

**Fanta Koné** — Cloud & Security Engineer | DevOps | AI

- 🌐 [fantakone.com](https://fantakone.com)
- 💼 [Malt](https://www.malt.fr/profile/fantadeazevedo)
