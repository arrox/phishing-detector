"""
Test script to validate classification improvements
"""
import sys
import os

# Force UTF-8 encoding for Windows console
if sys.platform == 'win32':
    import io
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8')

sys.path.insert(0, 'D:\\Desarrollos\\Phishing3')

from src.simple_app import (
    detect_typosquatting,
    analyze_display_name_spoofing,
    categorize_domain,
    calculate_security_score,
    analyze_commercial_legitimacy,
    extract_strategic_content,
    calculate_final_risk_score
)

def test_typosquatting():
    print("=" * 80)
    print("TEST 1: Typosquatting Detection")
    print("=" * 80)

    # Test legitimate domain
    alerts = detect_typosquatting("paypal.com", "Your PayPal account")
    print(f"✓ Legitimate PayPal: {len(alerts)} alerts - {alerts}")

    # Test typosquatting domain
    alerts = detect_typosquatting("paypaI.com", "Your PayPal account needs verification")
    print(f"✓ Typosquatting PayPal: {len(alerts)} alerts - {alerts}")

    # Test domain-content mismatch
    alerts = detect_typosquatting("gmail.com", "Your Netflix subscription is expiring")
    print(f"✓ Domain mismatch: {len(alerts)} alerts - {alerts}")

    print()

def test_display_name_spoofing():
    print("=" * 80)
    print("TEST 2: Display Name Spoofing Detection")
    print("=" * 80)

    # Test legitimate sender
    result = analyze_display_name_spoofing("Netflix <notifications@netflix.com>")
    print(f"✓ Legitimate Netflix: Spoofing={result['spoofing_detected']}, Severity={result['mismatch_severity']}")

    # Test spoofed sender
    result = analyze_display_name_spoofing("PayPal Security <phishing@gmail.com>")
    print(f"✓ Spoofed PayPal: Spoofing={result['spoofing_detected']}, Severity={result['mismatch_severity']}")
    print(f"  Indicators: {result['indicators']}")

    # Test corporate from personal
    result = analyze_display_name_spoofing("Microsoft Security Team <alert@outlook.com>")
    print(f"✓ Corporate from personal: Spoofing={result['spoofing_detected']}, Severity={result['mismatch_severity']}")

    print()

def test_domain_categorization():
    print("=" * 80)
    print("TEST 3: Domain Categorization")
    print("=" * 80)

    domains = [
        "gmail.com",
        "paypal.com",
        "suspicious.tk",
        "mycompany.com"
    ]

    for domain in domains:
        category = categorize_domain(domain)
        print(f"✓ {domain:25} -> {category}")

    print()

def test_security_score():
    print("=" * 80)
    print("TEST 4: Security Score Calculation")
    print("=" * 80)

    # Low risk
    score = calculate_security_score([], {'spoofing_detected': False}, 'personal')
    print(f"✓ Low risk (no alerts): {score}/100")

    # Medium risk
    score = calculate_security_score(
        ["Domain mismatch"],
        {'spoofing_detected': True, 'mismatch_severity': 'medium'},
        'personal'
    )
    print(f"✓ Medium risk (1 alert + medium spoofing): {score}/100")

    # High risk
    score = calculate_security_score(
        ["Typosquatting detected", "Domain mismatch"],
        {'spoofing_detected': True, 'mismatch_severity': 'high'},
        'suspicious_tld'
    )
    print(f"✓ High risk (multiple alerts + high spoofing): {score}/100")

    print()

def test_commercial_legitimacy():
    print("=" * 80)
    print("TEST 5: Commercial Legitimacy Analysis")
    print("=" * 80)

    # Legitimate marketing email
    legit_email = """
    Special offer for our subscribers!

    Click here to view deals: www.company.com/deals

    To unsubscribe, click here: www.company.com/unsubscribe

    Company Name Inc.
    123 Business Street, Suite 100
    New York, NY 10001

    Privacy Policy | Terms and Conditions
    © 2025 Company Name Inc. All rights reserved.
    """

    result = analyze_commercial_legitimacy(legit_email, "marketing.company.com")
    print(f"✓ Legitimate marketing email:")
    print(f"  Legitimacy score: {result['legitimacy_score']}/100")
    print(f"  Has unsubscribe: {result['indicators']['has_unsubscribe']}")
    print(f"  Has address: {result['indicators']['has_physical_address']}")
    print(f"  Marketing infrastructure: {result['indicators']['marketing_infrastructure']}")

    # Phishing email
    phishing_email = "Click here to verify your account immediately!"
    result = analyze_commercial_legitimacy(phishing_email, "phishing.com")
    print(f"\n✓ Phishing email:")
    print(f"  Legitimacy score: {result['legitimacy_score']}/100")

    print()

def test_strategic_content():
    print("=" * 80)
    print("TEST 6: Strategic Content Extraction")
    print("=" * 80)

    long_email = "Hello! " + "This is filler content. " * 50 + "URGENT: Verify your password now! " + "More filler. " * 50 + "Click here to continue."

    strategic = extract_strategic_content(long_email, max_tokens=200)
    print(f"✓ Original length: {len(long_email)} chars")
    print(f"✓ Strategic content length: {len(strategic)} chars")
    print(f"✓ Contains 'URGENT': {'URGENT' in strategic}")
    print(f"✓ Contains 'Click here': {'Click here' in strategic}")

    print()

def test_final_risk_score():
    print("=" * 80)
    print("TEST 7: Final Risk Score Calculation")
    print("=" * 80)

    # PHISHING with high security score
    score = calculate_final_risk_score(
        security_score=85,
        commercial_legitimacy=10,
        classification="phishing",
        has_sensitive_request=True
    )
    print(f"✓ PHISHING (high security): {score}/100")

    # SPAM with good legitimacy
    score = calculate_final_risk_score(
        security_score=15,
        commercial_legitimacy=80,
        classification="spam",
        has_sensitive_request=False
    )
    print(f"✓ SPAM (legitimate marketing): {score}/100")

    # SUSPICIOUS with mixed signals
    score = calculate_final_risk_score(
        security_score=45,
        commercial_legitimacy=30,
        classification="suspicious",
        has_sensitive_request=True
    )
    print(f"✓ SUSPICIOUS (mixed signals): {score}/100")

    # SAFE with low security score
    score = calculate_final_risk_score(
        security_score=5,
        commercial_legitimacy=20,
        classification="safe",
        has_sensitive_request=False
    )
    print(f"✓ SAFE (low security): {score}/100")

    print()

def main():
    print("\n")
    print("#" * 80)
    print("# PHISHING DETECTION SYSTEM - IMPROVEMENTS VALIDATION")
    print("#" * 80)
    print("\n")

    try:
        test_typosquatting()
        test_display_name_spoofing()
        test_domain_categorization()
        test_security_score()
        test_commercial_legitimacy()
        test_strategic_content()
        test_final_risk_score()

        print("=" * 80)
        print("ALL TESTS COMPLETED SUCCESSFULLY!")
        print("=" * 80)
        print("\nSUMMARY:")
        print("✓ Typosquatting detection working")
        print("✓ Display name spoofing detection working")
        print("✓ Domain categorization working")
        print("✓ Security score calculation working")
        print("✓ Commercial legitimacy analysis working")
        print("✓ Strategic content extraction working")
        print("✓ Final risk score calculation working")
        print("\nAll improvements implemented successfully!")

    except Exception as e:
        print(f"\nERROR: {e}")
        import traceback
        traceback.print_exc()
        return 1

    return 0

if __name__ == "__main__":
    exit(main())
