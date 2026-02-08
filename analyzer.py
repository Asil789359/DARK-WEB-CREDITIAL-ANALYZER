import csv
import hashlib
import argparse
from collections import defaultdict, Counter
import re

def identify_hash(password):
    """
    Identify the hash type of the password.
    Returns: 'bcrypt', 'sha1', 'ntlm', or 'plaintext'
    """
    if password.startswith('$2a$') or password.startswith('$2b$') or password.startswith('$2y$'):
        return 'bcrypt'
    elif len(password) == 40 and re.match(r'^[a-fA-F0-9]{40}$', password):
        return 'sha1'
    elif len(password) == 32 and re.match(r'^[a-fA-F0-9]{32}$', password):
        return 'ntlm'
    else:
        return 'plaintext'

def parse_csv(file_path):
    """
    Parse the CSV file and return a list of (email, password) tuples.
    """
    data = []
    with open(file_path, 'r') as csvfile:
        reader = csv.DictReader(csvfile)
        for row in reader:
            email = row['email'].strip()
            password = row['password'].strip()
            data.append((email, password))
    return data

def detect_reuse(data):
    """
    Detect password reuse: return a dict of password -> list of emails using it.
    """
    reuse = defaultdict(list)
    for email, password in data:
        reuse[password].append(email)
    return reuse

def calculate_risk_per_domain(data, reuse):
    """
    Calculate risk score per domain: number of unique compromised emails per domain.
    """
    domain_risk = defaultdict(int)
    compromised_emails = set()
    for password, emails in reuse.items():
        if len(emails) > 1:  # Reuse detected
            for email in emails:
                domain = email.split('@')[-1]
                compromised_emails.add(email)
                domain_risk[domain] += 1
    return domain_risk

def main():
    parser = argparse.ArgumentParser(description='Dark Web Credential Leak Analyzer')
    parser.add_argument('csv_file', help='Path to the CSV file with email,password columns')
    args = parser.parse_args()

    data = parse_csv(args.csv_file)
    reuse = detect_reuse(data)
    risk = calculate_risk_per_domain(data, reuse)

    print("Risk Score per Domain (Number of compromised unique emails):")
    for domain, score in sorted(risk.items()):
        print(f"{domain}: {score}")

if __name__ == '__main__':
    main()
