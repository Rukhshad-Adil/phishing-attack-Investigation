import re
from urllib.parse import urlparse
import sys
import hashlib
import json

def save_report(results, filename="report.json"):
    """Save analysis results to JSON file"""
    with open(filename, 'w') as f:
        json.dump(results, f, indent=2)

def analyze_email(email_file):
    try:
        with open(email_file, 'r', encoding='utf-8') as f:
            email_content = f.read()
    except Exception as e:
        print(f"Error reading file: {str(e)}")
        return None

    analysis = {
        'headers': {},
        'links': [],
        'suspicious_keywords': [],
        'attachments': False,
        'email_auth': {},
        'metadata': {
            #email_content.encode(): Converts the email text (string) into bytes
            #hexdigest(): Converts the binary hash into readable hexadecimal string
            'sha256': hashlib.sha256(email_content.encode()).hexdigest()
        }
    }

    # Extract headers
    header_pattern = re.compile(r'^(From|To|Subject|Received-SPF):\s*(.*?)\s*$', re.M | re.I)
    analysis['headers'] = dict(header_pattern.findall(email_content))

    # Detect links
    url_pattern = re.compile(r'(https?://[^\s<>"]+|www\.[^\s<>"]+\.[^\s<>"]+)', re.I)
    analysis['links'] = [{
        'url': url,
        'domain': urlparse(url).netloc,
        'is_malicious': check_domain_reputation(urlparse(url).netloc)
    } for url in url_pattern.findall(email_content)]

    # Check keywords
    keywords = ['urgent', 'verify', 'account', 'suspended', 'password', 'login', 'security']
    analysis['suspicious_keywords'] = [kw for kw in keywords if kw in email_content.lower()]

    # Check attachments
    analysis['attachments'] = 'Content-Disposition: attachment' in email_content

    # Email authentication
    analysis['email_auth'] = check_email_auth(email_content)

    return analysis

def check_domain_reputation(domain):
    """Enhanced domain checker with common phishing patterns"""
    suspicious_patterns = [
        r'paypal.*(verify|secure|login)',
        r'bank.*(online|security)',
        r'(update|verify)\.\w+\.\w+',
        r'\d+\.\d+\.\d+\.\d+',
        r'\.(xyz|top|gq)\b'
    ]
    return any(re.search(pattern, domain, re.I) for pattern in suspicious_patterns)

def check_email_auth(email_content):
    """Check basic email authentication headers"""
    spf = 'pass' if 'spf=pass' in email_content.lower() else 'fail'
    dkim = 'pass' if 'dkim=pass' in email_content.lower() else 'fail'
    return {
        'SPF': spf,
        'DKIM': dkim,
        'DMARC': 'pass' if spf == 'pass' and dkim == 'pass' else 'fail'
    }

def print_results(results):
    """Console output formatting"""
    print("\nEmail Analysis Results:")
    print("=" * 40)
    print(f"From: {results['headers'].get('From', 'Unknown')}")
    print(f"Subject: {results['headers'].get('Subject', 'No Subject')}")
    
    print("\n Links Analysis:")
    for link in results['links']:
        status = "MALICIOUS" if link['is_malicious'] else "CLEAN"
        print(f"- {link['url']} ({link['domain']}) - {status}")
    
    print(f"\n Stats:")
    malicious_count = sum(1 for link in results['links'] if link['is_malicious'])
    print(f"- Malicious Links: {malicious_count}")
    print(f"- Suspicious Keywords: {', '.join(results['suspicious_keywords']) or 'None'}")
    print(f"- Email Auth: SPF={results['email_auth']['SPF']}, DKIM={results['email_auth']['DKIM']}, DMARC={results['email_auth']['DMARC']}")
    print(f"- Attachments: {'Yes' if results['attachments'] else 'No'}")
    print("=" * 40)

#Main
if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python email_analyzer.py <email_file.eml>")
        sys.exit(1)
    
    results = analyze_email(sys.argv[1])
    if results:
        print_results(results)
    else:
        print("Analysis failed. Check file path and format.")