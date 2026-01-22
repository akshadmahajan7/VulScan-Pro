import requests
import re
from bs4 import BeautifulSoup
from urllib.parse import urljoin

class VulnerabilityScanner:
    """
    Advanced core class for scanning web applications for common vulnerabilities 
    including XSS, SQLi, CSRF, and Missing Security Headers.
    """
    def __init__(self):
        self.headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
        }
        self.vulnerabilities = []
        self.payloads = self._load_payloads()
        self.response_text = ""
        self.response_headers = {}
        self.url_being_scanned = ""

    def _load_payloads(self):
        """Loads vulnerability payloads from respective files with advanced fallbacks."""
        payload_data = {}
        
        # Load XSS Payloads
        try:
            # Note: Changed path to current directory to match your request 
            with open('xss.txt', 'r') as f:
                payload_data['xss'] = [line.strip() for line in f if line.strip() and not line.startswith('#')]
        except FileNotFoundError:
            # Advanced fallbacks [cite: 3, 4]
            payload_data['xss'] = ["<script>alert(1)</script>", "\"><svg/onload=alert(1)>", "<img src=x onerror=alert(1)>"]
            
        # Load SQLi Payloads
        try:
            with open('sqli.txt', 'r') as f:
                payload_data['sqli'] = [line.strip() for line in f if line.strip() and not line.startswith('#')]
        except FileNotFoundError:
            # Advanced fallbacks [cite: 3, 5]
            payload_data['sqli'] = ["' OR '1'='1 --", '" OR 1=1 --', "1' ORDER BY 1--", "1' UNION SELECT NULL,NULL--"]
            
        return payload_data
    
    def _analyze_sqli_response(self, response):
        """Checks the response content for common SQL error messages using advanced patterns."""
        sqli_error_patterns = [
            r"sql syntax", r"mysql_fetch_array\(\)", 
            r"supplied argument is not a valid MySQL result", 
            r"ODBC Oracle Driver", r"SQLSTATE", r"database error", r"query failed",
            r"PostgreSQL.*ERROR", r"Warning.*mssql_query", r"SQLite/JDBCDriver"
        ]
        
        content = response.text.lower()
        for pattern in sqli_error_patterns:
            if re.search(pattern, content):
                return True
        return False

    def _get_all_forms(self, url):
        """Extracts all form details from a given URL."""
        try:
            response = requests.get(url, headers=self.headers, timeout=10)
            self.response_text = response.text
            self.response_headers = response.headers
            
            soup = BeautifulSoup(response.content, "html.parser")
            forms = []
            
            for form in soup.find_all("form"):
                action = form.get('action')
                target_url = urljoin(url, action) if action else url

                form_details = {'method': form.get('method', 'GET'), 'inputs': [], 'action': target_url}
                
                for input_tag in form.find_all(["input", "textarea", "select"]):
                    input_details = {
                        'type': input_tag.get('type', 'text'),
                        'name': input_tag.get('name'),
                        'value': input_tag.get('value', '')
                    }
                    if input_details['name']:
                        form_details['inputs'].append(input_details)
                
                forms.append(form_details)
            return forms
        
        except requests.exceptions.RequestException:
            return []

    def _scan_form(self, form_details):
        """Submits payloads to a single form and checks for XSS/SQLi."""
        target_url = form_details['action']
        method = form_details.get('method', 'GET').upper()
        inputs = form_details.get('inputs', [])
        
        for input_field in inputs:
            input_name = input_field.get('name')
            if not input_name or input_field.get('type') == 'hidden':
                continue

            # --- XSS Testing ---
            for xss_payload in self.payloads.get('xss', []):
                data = {i['name']: xss_payload if i['name'] == input_name else i.get('value', 'test') for i in inputs if i.get('name')}
                try:
                    r = requests.post(target_url, data=data, headers=self.headers, timeout=3) if method == 'POST' else requests.get(target_url, params=data, headers=self.headers, timeout=3)
                    if xss_payload in r.text:
                        self.vulnerabilities.append({
                            'url': target_url, 'type': 'XSS (Reflected)', 
                            'severity': 'High', 'evidence': f"Payload reflected in input '{input_name}'",
                            'category': 'Injection'
                        })
                        break # Optimization: Stop after first confirmed hit per field 
                except requests.exceptions.RequestException:
                    continue

            # --- SQLi Testing ---
            for sqli_payload in self.payloads.get('sqli', []):
                data = {i['name']: sqli_payload if i['name'] == input_name else i.get('value', 'test') for i in inputs if i.get('name')}
                try:
                    r = requests.post(target_url, data=data, headers=self.headers, timeout=3) if method == 'POST' else requests.get(target_url, params=data, headers=self.headers, timeout=3)
                    if self._analyze_sqli_response(r):
                        self.vulnerabilities.append({
                            'url': target_url, 'type': 'SQL Injection (Error-Based)', 
                            'severity': 'Critical', 'evidence': f"SQL error in input '{input_name}'",
                            'category': 'Injection'
                        })
                        break # Optimization: Stop after first confirmed hit per field 
                except requests.exceptions.RequestException:
                    continue
            
    def _check_security_headers(self):
        """Checks for common missing security headers."""
        required_headers = {
            'Strict-Transport-Security': 'HSTS (HTTP Strict Transport Security)',
            'Content-Security-Policy': 'CSP (Content Security Policy)',
            'X-Frame-Options': 'Prevents Clickjacking',
            'X-Content-Type-Options': 'Prevents MIME-sniffing',
            'Referrer-Policy': 'Controls referrer leakage'
        }
        
        for name, desc in required_headers.items():
            if name not in self.response_headers:
                self.vulnerabilities.append({
                    'url': self.url_being_scanned, 
                    'type': 'Missing Security Header', 
                    'severity': 'Low', 
                    'evidence': f"Missing: {name} ({desc})",
                    'category': 'Misconfiguration'
                })
            
    def _check_csrf(self, forms):
        """Checks if POST forms contain anti-CSRF token patterns."""
        csrf_token_names = ['csrf', 'token', 'anti-csrf', '_csrf', 'authenticity_token']
        
        for form in forms:
            if form.get('method', 'GET').upper() == 'POST':
                has_token = any(
                    input_field['type'] == 'hidden' and 
                    any(t_name in input_field['name'].lower() for t_name in csrf_token_names)
                    for input_field in form['inputs']
                )
                
                if not has_token:
                    self.vulnerabilities.append({
                        'url': form['action'], 
                        'type': 'Potential CSRF Vulnerability', 
                        'severity': 'Medium', 
                        'evidence': f"POST form lacks anti-CSRF token.",
                        'category': 'Misconfiguration'
                    })

    def run_scan(self, target_url):
        """Initiates the security scan."""
        self.vulnerabilities = []
        self.url_being_scanned = target_url
        forms = self._get_all_forms(target_url)

        if self.response_headers:
            self._check_security_headers()
        self._check_csrf(forms)
        
        for form in forms:
            self._scan_form(form)
            
        return self.vulnerabilities
