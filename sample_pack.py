SAMPLE_PACK = [
    {
        "slug": "credential-reset-spoof",
        "title": "Credential reset spoof",
        "filename": "sample_credential_reset.txt",
        "description": "Spoofed sender with a direct-IP verification link and urgent wording.",
        "tags": ["Credential Theft", "Brand Abuse"],
        "text": (
            "From: security@micros0ft.com\n"
            "Subject: Urgent password reset required\n\n"
            "Your account will be locked immediately unless you verify your device.\n"
            "Open http://203.0.113.55/login and complete the reset now.\n"
        ),
    },
    {
        "slug": "invoice-clickbait",
        "title": "Invoice clickbait",
        "filename": "sample_invoice_clickbait.txt",
        "description": "Finance-themed lure pointing to a suspicious TLD.",
        "tags": ["Finance", "Invoice"],
        "text": (
            "From: billing@paypa1.com\n"
            "Subject: Action required for invoice 4478\n\n"
            "Please review the attached invoice by visiting https://secure-billing.click/invoice/4478.\n"
        ),
    },
    {
        "slug": "benign-order-update",
        "title": "Benign order update",
        "filename": "sample_order_update.txt",
        "description": "Legitimate-looking clean sample for contrast.",
        "tags": ["Benign"],
        "text": (
            "From: noreply@amazon.com\n"
            "Subject: Shipping update\n\n"
            "Your package is on the way. Track it at https://www.amazon.com/orders.\n"
        ),
    },
    {
        "slug": "vip-targeting",
        "title": "VIP targeting request",
        "filename": "sample_vip_targeting.txt",
        "description": "Executive impersonation with pressure language.",
        "tags": ["VIP Targeting", "Executive Fraud"],
        "text": (
            "From: ceo@appl3.com\n"
            "Subject: Immediate action required\n\n"
            "I need this payment sent immediately. Verify the beneficiary details here: https://appl3-payments.xyz/beneficiary.\n"
        ),
    },
]
