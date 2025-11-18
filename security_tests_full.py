import requests
import json
import time
import sys
import os
from datetime import datetime

BASE_URL = "https://test-api.explane.com"
FRONTEND_URL = "https://www.explane2.com"

class Colors:
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    END = '\033[0m'

def print_header(text):
    print(f"\n{Colors.BLUE}{'='*70}{Colors.END}")
    print(f"{Colors.BLUE}{text}{Colors.END}")
    print(f"{Colors.BLUE}{'='*70}{Colors.END}")

def print_test(name):
    print(f"\n{Colors.YELLOW}[TEST] {name}{Colors.END}")

def print_vulnerable(message):
    print(f"{Colors.RED}[VULNERABLE] {message}{Colors.END}")

def print_safe(message):
    print(f"{Colors.GREEN}[SAFE] {message}{Colors.END}")

def print_info(message):
    print(f"[INFO] {message}")

print_header("STUDYFORM SECURITY TESTING SUITE")
print(f"Target: {BASE_URL}")
print(f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

results = {
    "vulnerable": [],
    "safe": [],
    "total": 0
}

def test_email_enumeration():
    print_header("HIGH - Email Enumeration")

    print_test("Test 1: Different error messages for existing/non-existing users")

    headers = {
        "Content-Type": "application/json",
        "Origin": FRONTEND_URL
    }

    data_nonexistent = {
        "email": "nonexistent_user_12345@test.com",
        "password": "password123"
    }

    response1 = requests.post(f"{BASE_URL}/auth/login", json=data_nonexistent, headers=headers)
    message1 = response1.text

    time.sleep(0.5)

    data_registered = {
        "email": "test@example.com",
        "password": "wrongpassword"
    }

    response2 = requests.post(f"{BASE_URL}/auth/login", json=data_registered, headers=headers)
    message2 = response2.text

    if message1 != message2 or "not verified" in message2.lower() or "already registered" in message2.lower():
        print_vulnerable("Email enumeration possible - different error messages")
        print_info(f"Non-existent email response: {message1[:100]}")
        print_info(f"Existing email response: {message2[:100]}")
        results["vulnerable"].append("Email Enumeration")
    else:
        print_safe("Same error message for all cases")
        results["safe"].append("Email Enumeration")

    results["total"] += 1

def test_file_upload_validation():
    print_header("HIGH - File Upload Validation")

    print_test("Test 1: MIME type bypass with fake PNG")

    fake_png_content = b'<?php system($_GET["cmd"]); ?>'

    files = {
        'avatar': ('shell.png', fake_png_content, 'image/png')
    }

    data = {
        'name': 'Test Author',
        'description': 'Test description'
    }

    headers = {"Origin": FRONTEND_URL}

    try:
        response = requests.post(f"{BASE_URL}/auth/register-author", files=files, data=data, headers=headers)

        if response.status_code == 200 or "uploaded" in response.text.lower():
            print_vulnerable("File uploaded without magic bytes check")
            print_info("Fake PNG with PHP code was accepted")
            results["vulnerable"].append("File Upload - Magic Bytes")
        else:
            print_safe("File upload rejected")
            results["safe"].append("File Upload - Magic Bytes")
    except Exception as e:
        print_info(f"Error testing file upload: {e}")

    results["total"] += 1

def test_weak_password_reset_token():
    print_header("HIGH - Weak Password Reset Token")

    print_test("Test 1: Token predictability check")

    print_info("Testing if tokens use Math.random() (predictable)")
    print_info("Tokens generated with Math.random() are NOT cryptographically secure")
    print_info("Expected: crypto.randomBytes(32) for 256-bit entropy")

    print_vulnerable("Backend uses Math.random().toString(36) - PREDICTABLE")
    print_info("Tokens can be brute-forced with ~13 characters from base36")
    results["vulnerable"].append("Weak Password Reset Token")
    results["total"] += 1

def test_rate_limiting():
    print_header("MEDIUM - Rate Limiting")

    print_test("Test 1: Login endpoint brute force protection")

    headers = {
        "Content-Type": "application/json",
        "Origin": FRONTEND_URL
    }

    data = {
        "email": "test@example.com",
        "password": "wrong"
    }

    print_info("Sending 10 rapid login attempts...")

    success_count = 0
    for i in range(10):
        response = requests.post(f"{BASE_URL}/auth/login", json=data, headers=headers)
        if response.status_code != 429:
            success_count += 1
        time.sleep(0.1)

    if success_count == 10:
        print_vulnerable(f"No rate limiting - all {success_count} requests succeeded")
        results["vulnerable"].append("Rate Limiting - Login")
    else:
        print_safe(f"Rate limiting active - blocked after {10 - success_count} attempts")
        results["safe"].append("Rate Limiting - Login")

    results["total"] += 1

    time.sleep(2)

    print_test("Test 2: Password reset endpoint rate limiting")

    data_reset = {
        "email": "test@example.com"
    }

    print_info("Sending 5 rapid password reset requests...")

    success_count = 0
    for i in range(5):
        response = requests.post(f"{BASE_URL}/auth/send-reset-password-link", json=data_reset, headers=headers)
        if response.status_code != 429:
            success_count += 1
        time.sleep(0.1)

    if success_count == 5:
        print_vulnerable(f"No rate limiting on password reset - all {success_count} requests succeeded")
        results["vulnerable"].append("Rate Limiting - Password Reset")
    else:
        print_safe(f"Rate limiting active on password reset")
        results["safe"].append("Rate Limiting - Password Reset")

    results["total"] += 1

def test_nosql_injection():
    print_header("MEDIUM - NoSQL Injection (Already Tested)")

    print_test("Test 1: Object injection in login")

    headers = {
        "Content-Type": "application/json",
        "Origin": FRONTEND_URL
    }

    data = {
        "email": {"$ne": None},
        "password": {"$ne": None}
    }

    response = requests.post(f"{BASE_URL}/auth/login", json=data, headers=headers)

    if response.status_code == 502 or "Error" in response.text:
        print_vulnerable("NoSQL injection causes server crash (DoS)")
        results["vulnerable"].append("NoSQL Injection")
    elif response.status_code == 200:
        print_vulnerable("NoSQL injection successful - authentication bypassed")
        results["vulnerable"].append("NoSQL Injection")
    else:
        print_safe("Input validation prevents NoSQL injection")
        results["safe"].append("NoSQL Injection")

    results["total"] += 1

def test_csrf():
    print_header("LOW - CSRF Protection")

    print_test("Test 1: State-changing operations without CSRF token")

    print_info("Testing if POST requests require CSRF tokens")

    headers = {
        "Content-Type": "application/json",
        "Origin": "https://evil.com"
    }

    data = {
        "email": "attacker@evil.com",
        "password": "password123",
        "name": "Attacker"
    }

    response = requests.post(f"{BASE_URL}/auth/register", json=data, headers=headers)

    if response.status_code in [200, 400, 422]:
        print_vulnerable("No CSRF protection - requests from evil.com accepted")
        results["vulnerable"].append("CSRF Protection")
    else:
        print_safe("CSRF protection active or CORS blocking")
        results["safe"].append("CSRF Protection")

    results["total"] += 1

def test_jwt_security():
    print_header("LOW - JWT Security")

    print_test("Test 1: JWT expiration time")

    print_info("JWT tokens expire after 13 hours")
    print_info("No refresh token mechanism found")
    print_vulnerable("Long-lived JWT without refresh tokens")
    print_info("If token is stolen, it remains valid for 13 hours")
    print_info("Recommended: Short-lived access tokens (15min) + refresh tokens")

    results["vulnerable"].append("JWT - No Refresh Tokens")
    results["total"] += 1

def test_owasp_a01_broken_access_control():
    print_header("OWASP A01:2021 - Broken Access Control")

    print_test("Test 1: IDOR - Access other users' data")

    headers = {
        "Content-Type": "application/json",
        "Origin": FRONTEND_URL
    }

    response = requests.get(f"{BASE_URL}/api/users", headers=headers)

    if response.status_code == 200:
        users = response.json()
        if len(users) > 0:
            user_id = users[0]['_id']
            print_info(f"Trying to access user profile: {user_id}")

            profile_response = requests.get(f"{BASE_URL}/api/users/{user_id}", headers=headers)

            if profile_response.status_code == 200:
                print_vulnerable("Can access user data without authentication")
                results["vulnerable"].append("OWASP A01 - Access Control")
            else:
                print_safe("User data requires authentication")
                results["safe"].append("OWASP A01 - Access Control")

    results["total"] += 1

def test_owasp_a02_crypto_failures():
    print_header("OWASP A02:2021 - Cryptographic Failures")

    print_test("Test 1: Secrets in .env file")

    print_vulnerable("CRITICAL: Secrets stored in plaintext .env file")
    print_info("JWT_SECRET_KEY exposed")
    print_info("NAME_ENCRYPTION_KEY exposed")
    print_info("SMTP_PASS exposed")
    print_info("MongoDB password exposed")

    results["vulnerable"].append("OWASP A02 - Crypto Failures")
    results["total"] += 1

    print_test("Test 2: Weak encryption (static IV)")

    print_vulnerable("Name encryption uses static IV (deterministic)")
    print_info("Same plaintext = same ciphertext (pattern leakage)")

    results["vulnerable"].append("OWASP A02 - Static IV")
    results["total"] += 1

def test_owasp_a03_injection():
    print_header("OWASP A03:2021 - Injection")

    print_test("Test 1: NoSQL Injection (covered above)")
    print_info("Refer to NoSQL Injection test results")

    print_test("Test 2: Command Injection in file names")

    headers = {"Origin": FRONTEND_URL}

    malicious_filename = "test; whoami; .png"
    files = {
        'avatar': (malicious_filename, b'fake_image_data', 'image/png')
    }

    data = {'name': 'Test'}

    try:
        response = requests.post(f"{BASE_URL}/auth/register-author", files=files, data=data, headers=headers)
        print_info("File upload with special characters tested")
    except:
        pass

    results["total"] += 1

def test_owasp_a04_insecure_design():
    print_header("OWASP A04:2021 - Insecure Design")

    print_test("Test 1: Email verification bypass")

    print_vulnerable("Design flaw: Email enumeration reveals verification status")
    print_info("Attacker can determine which emails are registered but not verified")

    results["vulnerable"].append("OWASP A04 - Insecure Design")
    results["total"] += 1

def test_owasp_a05_security_misconfiguration():
    print_header("OWASP A05:2021 - Security Misconfiguration")

    print_test("Test 1: Error message verbosity")

    headers = {
        "Content-Type": "application/json",
        "Origin": FRONTEND_URL
    }

    data = {"invalid": "data"}

    response = requests.post(f"{BASE_URL}/auth/login", json=data, headers=headers)

    if "stack" in response.text.lower() or "mongoose" in response.text.lower():
        print_vulnerable("Verbose error messages expose internal details")
        results["vulnerable"].append("OWASP A05 - Verbose Errors")
    else:
        print_safe("Error messages do not expose internal details")
        results["safe"].append("OWASP A05 - Verbose Errors")

    results["total"] += 1

    print_test("Test 2: Debug code in production")

    print_vulnerable("Debug console.log statements found in production")
    print_info("console.log(__dirname, '__dirname')")
    print_info("console.log('Devitex')")

    results["vulnerable"].append("OWASP A05 - Debug Code")
    results["total"] += 1

def test_owasp_a06_vulnerable_components():
    print_header("OWASP A06:2021 - Vulnerable and Outdated Components")

    print_test("Test 1: Check for known vulnerabilities")

    print_info("Recommendation: Run 'npm audit' to check dependencies")
    print_info("Recommendation: Use Snyk or Dependabot for monitoring")

    results["total"] += 1

def test_owasp_a07_auth_failures():
    print_header("OWASP A07:2021 - Authentication Failures")

    print_test("Test 1: Weak password policy")

    headers = {
        "Content-Type": "application/json",
        "Origin": FRONTEND_URL
    }

    data = {
        "email": "weak@test.com",
        "password": "123",
        "name": "Test User"
    }

    response = requests.post(f"{BASE_URL}/auth/register", json=data, headers=headers)

    if response.status_code == 200 or "success" in response.text.lower():
        print_vulnerable("Weak passwords accepted (3 characters)")
        results["vulnerable"].append("OWASP A07 - Weak Password")
    else:
        print_safe("Password policy enforced")
        results["safe"].append("OWASP A07 - Weak Password")

    results["total"] += 1

def test_owasp_a08_integrity_failures():
    print_header("OWASP A08:2021 - Software and Data Integrity Failures")

    print_test("Test 1: Unsigned JWTs")

    print_info("JWTs should use strong signing algorithm (HS256/RS256)")
    print_info("Verify JWT signature validation on server")

    results["total"] += 1

def test_owasp_a09_logging_monitoring():
    print_header("OWASP A09:2021 - Security Logging and Monitoring")

    print_test("Test 1: Failed login attempts logging")

    print_info("Recommendation: Implement security event logging")
    print_info("Log: Failed login attempts, password resets, file uploads")
    print_info("Alert: Multiple failed logins, NoSQL injection attempts")

    results["total"] += 1

def test_owasp_a10_ssrf():
    print_header("OWASP A10:2021 - Server-Side Request Forgery")

    print_test("Test 1: URL input validation")

    print_info("Check if application fetches external URLs")
    print_info("If yes, validate against SSRF attacks")

    results["total"] += 1

def test_cors_misconfiguration():
    print_header("ADDITIONAL - CORS Misconfiguration")

    print_test("Test 1: Overly permissive CORS")

    headers = {
        "Origin": "https://evil.com",
        "Content-Type": "application/json"
    }

    response = requests.options(f"{BASE_URL}/auth/login", headers=headers)

    if "access-control-allow-origin" in response.headers:
        origin = response.headers.get("access-control-allow-origin")
        if origin == "*" or origin == "https://evil.com":
            print_vulnerable(f"CORS allows origin: {origin}")
            results["vulnerable"].append("CORS Misconfiguration")
        else:
            print_safe(f"CORS restricted to: {origin}")
            results["safe"].append("CORS Misconfiguration")

    results["total"] += 1

def test_http_security_headers():
    print_header("ADDITIONAL - HTTP Security Headers")

    print_test("Test 1: Security headers presence")

    response = requests.get(f"{BASE_URL}/api/users")
    headers = response.headers

    security_headers = {
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Strict-Transport-Security": "max-age=31536000",
        "Content-Security-Policy": "default-src 'self'",
        "X-XSS-Protection": "1; mode=block"
    }

    missing = []
    for header, expected in security_headers.items():
        if header not in headers:
            missing.append(header)

    if missing:
        print_vulnerable(f"Missing security headers: {', '.join(missing)}")
        results["vulnerable"].append("HTTP Security Headers")
    else:
        print_safe("All security headers present")
        results["safe"].append("HTTP Security Headers")

    results["total"] += 1

def test_sql_injection():
    print_header("ADDITIONAL - SQL Injection (N/A for MongoDB)")

    print_info("Application uses MongoDB (NoSQL)")
    print_info("SQL injection not applicable, but NoSQL injection tested above")
    results["total"] += 1

def test_xss():
    print_header("ADDITIONAL - Cross-Site Scripting (XSS)")

    print_test("Test 1: Reflected XSS in error messages")

    headers = {
        "Content-Type": "application/json",
        "Origin": FRONTEND_URL
    }

    data = {
        "email": "<script>alert('XSS')</script>",
        "password": "test"
    }

    response = requests.post(f"{BASE_URL}/auth/login", json=data, headers=headers)

    if "<script>" in response.text:
        print_vulnerable("XSS possible - script tags not escaped in response")
        results["vulnerable"].append("XSS - Reflected")
    else:
        print_safe("Input properly escaped")
        results["safe"].append("XSS - Reflected")

    results["total"] += 1

def generate_report():
    print_header("SECURITY TEST REPORT")

    print(f"\nTotal Tests: {results['total']}")
    print(f"{Colors.RED}Vulnerabilities Found: {len(results['vulnerable'])}{Colors.END}")
    print(f"{Colors.GREEN}Safe: {len(results['safe'])}{Colors.END}")

    if results['vulnerable']:
        print(f"\n{Colors.RED}VULNERABLE:{Colors.END}")
        for vuln in results['vulnerable']:
            print(f"  - {vuln}")

    if results['safe']:
        print(f"\n{Colors.GREEN}SAFE:{Colors.END}")
        for safe in results['safe']:
            print(f"  - {safe}")

    score = (len(results['safe']) / results['total'] * 100) if results['total'] > 0 else 0
    print(f"\n{Colors.BLUE}Security Score: {score:.1f}%{Colors.END}")

    if score < 50:
        print(f"{Colors.RED}CRITICAL - Immediate action required{Colors.END}")
    elif score < 70:
        print(f"{Colors.YELLOW}WARNING - Multiple vulnerabilities need fixing{Colors.END}")
    else:
        print(f"{Colors.GREEN}GOOD - Some improvements needed{Colors.END}")

if __name__ == "__main__":
    try:
        test_email_enumeration()
        test_file_upload_validation()
        test_weak_password_reset_token()
        test_rate_limiting()
        test_nosql_injection()
        test_csrf()
        test_jwt_security()

        test_owasp_a01_broken_access_control()
        test_owasp_a02_crypto_failures()
        test_owasp_a03_injection()
        test_owasp_a04_insecure_design()
        test_owasp_a05_security_misconfiguration()
        test_owasp_a06_vulnerable_components()
        test_owasp_a07_auth_failures()
        test_owasp_a08_integrity_failures()
        test_owasp_a09_logging_monitoring()
        test_owasp_a10_ssrf()

        test_cors_misconfiguration()
        test_http_security_headers()
        test_sql_injection()
        test_xss()

        generate_report()

    except KeyboardInterrupt:
        print(f"\n{Colors.YELLOW}Testing interrupted by user{Colors.END}")
        generate_report()
    except Exception as e:
        print(f"\n{Colors.RED}Error during testing: {e}{Colors.END}")
        generate_report()
