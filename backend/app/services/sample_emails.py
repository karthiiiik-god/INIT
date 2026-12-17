"""Deterministic synthetic email evidence for safe SHIELD demonstrations."""
from datetime import datetime, timedelta


def sample_email_rows() -> list[dict[str, str]]:
    now = datetime.utcnow().replace(microsecond=0)
    rows: list[dict[str, str]] = []
    for index in range(120):
        stamp = (now - timedelta(days=6) + timedelta(minutes=index * 67)).isoformat() + "Z"
        row = {
            "sender_name": "SHIELD Operations",
            "sender_email": f"operations{index % 4 + 1}@shield.example",
            "recipient_email": f"analyst{index % 6 + 1}@shield.example",
            "subject": f"Weekly workspace update {index + 1:03d}",
            "body": "The weekly workspace summary is ready. Review the approved internal dashboard when convenient.",
            "timestamp": stamp,
            "reply_to": "",
            "cc": "",
            "attachment_filenames": "",
            "authentication_results": "spf=pass; dkim=pass; dmarc=pass",
        }
        benign_kind = index % 4
        if benign_kind == 0:
            row.update({
                "sender_name": "SHIELD People Team", "sender_email": f"people{index % 3 + 1}@shield.example",
                "subject": "People team: benefits enrollment reminder",
                "body": "The annual benefits enrollment window is open. Review the employee handbook on the approved internal portal.",
            })
        elif benign_kind == 1:
            row.update({
                "sender_name": "Calendar Services", "sender_email": f"calendar{index % 3 + 1}@shield.example",
                "subject": "Meeting invitation: project planning",
                "body": "You are invited to the project planning meeting on Thursday. The agenda is available in the approved team workspace.",
            })
        elif benign_kind == 2:
            row.update({
                "sender_name": "Customer Support", "sender_email": f"support{index % 3 + 1}@shield.example",
                "subject": "Customer communication: service update",
                "body": "A customer requested an update about a routine service appointment. Please reply through the approved support queue.",
            })
        elif index >= 110:
            row.update({
                "sender_name": "Field Services Partner", "sender_email": f"dispatch{index}@partner.example",
                "subject": "Service window confirmation",
                "body": "Confirming the routine maintenance service window for next week. Contact the facilities desk if the time needs to change.",
            })
        if 20 <= index < 40:
            row.update({
                "sender_name": "Account Security",
                "sender_email": f"security-alert{index}@outside.example",
                "subject": "Urgent: verify your account now",
                "body": "Immediate action required. Your account will be suspended. Sign in to verify your password at http://198.51.100.22/verify/login",
                "authentication_results": "spf=fail; dkim=fail; dmarc=fail",
            })
        elif 40 <= index < 60:
            row.update({
                "sender_name": "Alex Morgan, CEO",
                "sender_email": f"alex.morgan{index}@shieId.example",
                "recipient_email": "finance@shield.example",
                "subject": "Urgent payment overdue — act now",
                "body": "Please arrange this wire transfer within 24 hours. Keep the transaction confidential and reply to me directly.",
                "reply_to": "payments@external.example",
                "attachment_filenames": "payment_details.xlsm",
                "authentication_results": "spf=softfail; dkim=pass; dmarc=fail",
            })
        elif 60 <= index < 80:
            row.update({
                "sender_name": "IT Help Desk",
                "sender_email": f"helpdesk{index}@vendor.example",
                "subject": "Password expires today — final warning",
                "body": "Confirm your password and enter your credentials using this link: https://tinyurl.com/shield-login",
                "attachment_filenames": "password-reset.js",
                "authentication_results": "spf=neutral; dkim=none; dmarc=none",
            })
        elif 80 <= index < 100:
            row.update({
                "sender_name": "Human Resources",
                "sender_email": f"hr{index}@shieId.example",
                "subject": "Confidential payroll file requested",
                "body": "Send the employee records and salary records to this external address today.",
                "reply_to": f"records{index}@outside.example",
                "attachment_filenames": "",
                "authentication_results": "spf=pass; dkim=pass; dmarc=pass",
            })
        elif 100 <= index < 110:
            row.update({
                "sender_name": "Vendor Billing",
                "sender_email": f"billing{index}@billing-top.example",
                "subject": "Invoice attached for review",
                "body": "Please review the attached invoice at http://billing-top.example/invoice.zip",
                "attachment_filenames": "invoice.xlsm",
                "authentication_results": "",
            })
        rows.append(row)
    return rows
