"""
Fake Website Detection System
Implements multi-factor analysis for detecting phishing and fraudulent websites
"""

import re
import ssl
import socket
import whois
import requests
from urllib.parse import urlparse
from datetime import datetime
from typing import Dict, List, Optional, Tuple
import dns.resolver


class WebsiteDetector:
    """Main class for detecting fake/phishing websites"""
    
    def __init__(self):
        # Expanded known brands database for better comparison
        # Format: domain -> brand info dict
        self.known_brands = {
            'bank': {
                'chase.com': {'official': 'chase.com', 'name': 'Chase Bank'},
                'bankofamerica.com': {'official': 'bankofamerica.com', 'name': 'Bank of America'},
                'wellsfargo.com': {'official': 'wellsfargo.com', 'name': 'Wells Fargo'},
                'citibank.com': {'official': 'citibank.com', 'name': 'Citibank'},
                'jpmorgan.com': {'official': 'jpmorgan.com', 'name': 'JPMorgan Chase'},
                'usbank.com': {'official': 'usbank.com', 'name': 'U.S. Bank'},
                'pnc.com': {'official': 'pnc.com', 'name': 'PNC Bank'},
                'tdbank.com': {'official': 'tdbank.com', 'name': 'TD Bank'},
                'hsbc.com': {'official': 'hsbc.com', 'name': 'HSBC'}
            },
            'tech': {
                'microsoft.com': {'official': 'microsoft.com', 'name': 'Microsoft'},
                'apple.com': {'official': 'apple.com', 'name': 'Apple'},
                'google.com': {'official': 'google.com', 'name': 'Google'},
                'amazon.com': {'official': 'amazon.com', 'name': 'Amazon'},
                'adobe.com': {'official': 'adobe.com', 'name': 'Adobe'},
                'oracle.com': {'official': 'oracle.com', 'name': 'Oracle'},
                'ibm.com': {'official': 'ibm.com', 'name': 'IBM'},
                'salesforce.com': {'official': 'salesforce.com', 'name': 'Salesforce'}
            },
            'social': {
                'facebook.com': {'official': 'facebook.com', 'name': 'Facebook'},
                'twitter.com': {'official': 'twitter.com', 'name': 'Twitter'},
                'instagram.com': {'official': 'instagram.com', 'name': 'Instagram'},
                'linkedin.com': {'official': 'linkedin.com', 'name': 'LinkedIn'},
                'tiktok.com': {'official': 'tiktok.com', 'name': 'TikTok'},
                'snapchat.com': {'official': 'snapchat.com', 'name': 'Snapchat'},
                'pinterest.com': {'official': 'pinterest.com', 'name': 'Pinterest'}
            },
            'email': {
                'gmail.com': {'official': 'gmail.com', 'name': 'Gmail'},
                'outlook.com': {'official': 'outlook.com', 'name': 'Microsoft Outlook'},
                'yahoo.com': {'official': 'yahoo.com', 'name': 'Yahoo Mail'},
                'icloud.com': {'official': 'icloud.com', 'name': 'iCloud'},
                'protonmail.com': {'official': 'protonmail.com', 'name': 'ProtonMail'}
            },
            'payment': {
                'paypal.com': {'official': 'paypal.com', 'name': 'PayPal'},
                'stripe.com': {'official': 'stripe.com', 'name': 'Stripe'},
                'square.com': {'official': 'square.com', 'name': 'Square'},
                'venmo.com': {'official': 'venmo.com', 'name': 'Venmo'}
            },
            'retail': {
                'ebay.com': {'official': 'ebay.com', 'name': 'eBay'},
                'walmart.com': {'official': 'walmart.com', 'name': 'Walmart'},
                'target.com': {'official': 'target.com', 'name': 'Target'},
                'costco.com': {'official': 'costco.com', 'name': 'Costco'}
            }
        }
        
        # Common misspellings and variations
        self.common_typos = {
            'rn': 'm', 'vv': 'w', '0o': 'o', 'il1': 'i', 'cl': 'd',
            '0': 'o', '1': 'i', '5': 's'
        }
    
    def analyze_domain_structure(self, url: str) -> Dict:
        """
        Analyze domain name for unusual patterns - misspellings, hyphens, extra letters, deceptive subdomains
        """
        try:
            parsed = urlparse(url)
            domain = parsed.netloc or ''
            
            if not domain:
                return {'error': 'Invalid URL - no domain found', 'risk_score': 50}
            
            domain = domain.lower()
            
            # Remove www. prefix for analysis
            if domain.startswith('www.'):
                domain = domain[4:]
            
            results = {
                'domain': domain,
                'suspicious_patterns': [],
                'risk_score': 0,
                'warnings': [],
                'is_original': False,
                'matched_brand': None,
                'official_domain': None,
                'verdict_type': 'unknown'  # 'original', 'fake', 'suspicious', 'unknown'
            }
            
            # Check for suspicious characters
            if domain.count('-') > 2:
                results['suspicious_patterns'].append('Multiple hyphens in domain')
                results['risk_score'] += 20
            
            # Check for numbers in domain (often suspicious)
            if re.search(r'\d', domain):
                results['suspicious_patterns'].append('Numbers in domain name')
                results['risk_score'] += 15
            
            # Check for common typosquatting patterns
            common_typos = ['rn', 'vv', '0o', 'il1']
            for typo in common_typos:
                if typo in domain:
                    results['suspicious_patterns'].append(f'Possible typo pattern: {typo}')
                    results['risk_score'] += 25
            
            # Check subdomain count (too many can be suspicious)
            parts = domain.split('.')
            if len(parts) > 3:
                results['suspicious_patterns'].append('Unusually long subdomain chain')
                results['risk_score'] += 15
            
            # Check for brand name variations and impersonation
            if len(parts) >= 2:
                base_domain = '.'.join(parts[-2:])
                domain_without_tld = parts[-2]
            else:
                base_domain = domain
                domain_without_tld = domain.split('.')[0] if '.' in domain else domain
            
            # Check all brands to find matches
            matched_brand_info = None
            is_exact_match = False
            
            for category, brands in self.known_brands.items():
                for brand_domain, brand_info in brands.items():
                    brand_name = brand_domain.split('.')[0]
                    brand_full = brand_domain
                    official_domain = brand_info.get('official', brand_domain)
                    brand_display_name = brand_info.get('name', brand_name)
                    
                    # Check for exact match (ORIGINAL/LEGITIMATE)
                    if base_domain == brand_full or base_domain == official_domain:
                        results['is_original'] = True
                        results['matched_brand'] = brand_display_name
                        results['official_domain'] = official_domain
                        results['verdict_type'] = 'original'
                        results['warnings'].append(f'✅ ORIGINAL: This is the official {brand_display_name} website')
                        is_exact_match = True
                        break
                    
                    # Check for brand name in domain (potential impersonation)
                    if brand_name in domain_without_tld and base_domain != brand_full:
                        # Calculate similarity to detect typosquatting
                        similarity = self._calculate_similarity(domain_without_tld, brand_name)
                        
                        if similarity > 0.7:  # High similarity but not exact = FAKE
                            if not matched_brand_info or similarity > matched_brand_info.get('similarity', 0):
                                matched_brand_info = {
                                    'brand': brand_display_name,
                                    'official': official_domain,
                                    'similarity': similarity,
                                    'type': 'typosquatting'
                                }
                        
                        # Check for added hyphens (suspicious)
                        if '-' in domain_without_tld and '-' not in brand_name:
                            if not matched_brand_info:
                                matched_brand_info = {
                                    'brand': brand_display_name,
                                    'official': official_domain,
                                    'similarity': similarity,
                                    'type': 'hyphen_attack'
                                }
                        
                        # Check for extra letters (suspicious)
                        if len(domain_without_tld) > len(brand_name) + 2:
                            extra_chars = len(domain_without_tld) - len(brand_name)
                            if extra_chars > 3:
                                if not matched_brand_info:
                                    matched_brand_info = {
                                        'brand': brand_display_name,
                                        'official': official_domain,
                                        'similarity': similarity,
                                        'type': 'character_addition'
                                    }
                
                if is_exact_match:
                    break
            
            # If we found a brand match but it's not exact, it's likely FAKE
            if matched_brand_info and not results['is_original']:
                results['matched_brand'] = matched_brand_info['brand']
                results['official_domain'] = matched_brand_info['official']
                results['verdict_type'] = 'fake'
                
                similarity = matched_brand_info['similarity']
                attack_type = matched_brand_info['type']
                
                if attack_type == 'typosquatting':
                    results['suspicious_patterns'].append(
                        f'🚨 FAKE: Possible brand impersonation - {matched_brand_info["brand"]} '
                        f'(similarity: {similarity:.2f})'
                    )
                    results['warnings'].append(
                        f'⚠️ This domain is impersonating {matched_brand_info["brand"]}! '
                        f'Official domain: {matched_brand_info["official"]}'
                    )
                    results['risk_score'] += 45
                elif attack_type == 'hyphen_attack':
                    results['suspicious_patterns'].append(
                        f'🚨 FAKE: Brand name with added hyphens - {matched_brand_info["brand"]}'
                    )
                    results['warnings'].append(
                        f'⚠️ This domain uses hyphens to impersonate {matched_brand_info["brand"]}! '
                        f'Official domain: {matched_brand_info["official"]}'
                    )
                    results['risk_score'] += 40
                elif attack_type == 'character_addition':
                    results['suspicious_patterns'].append(
                        f'🚨 FAKE: Brand name with extra characters - {matched_brand_info["brand"]}'
                    )
                    results['warnings'].append(
                        f'⚠️ This domain adds extra characters to impersonate {matched_brand_info["brand"]}! '
                        f'Official domain: {matched_brand_info["official"]}'
                    )
                    results['risk_score'] += 35
            
            # Check for homoglyph attacks (similar looking characters)
            homoglyphs = {
                'o': ['0', 'о'],
                'i': ['1', 'l', 'і'],
                'a': ['а'],
                'e': ['е']
            }
            for char, replacements in homoglyphs.items():
                for replacement in replacements:
                    if replacement in domain:
                        results['suspicious_patterns'].append(f'Possible homoglyph character: {replacement}')
                        results['risk_score'] += 20
            
            return results
            
        except Exception as e:
            return {'error': str(e), 'risk_score': 50}
    
    def _calculate_similarity(self, str1: str, str2: str) -> float:
        """Calculate similarity between two strings (simple character overlap)"""
        if not str1 or not str2:
            return 0.0
        
        str1 = str1.lower()
        str2 = str2.lower()
        
        if str1 == str2:
            return 1.0
        
        # Simple character overlap similarity
        set1 = set(str1)
        set2 = set(str2)
        intersection = len(set1 & set2)
        union = len(set1 | set2)
        
        if union == 0:
            return 0.0
        
        return intersection / union
    
    def check_ssl_certificate(self, url: str) -> Dict:
        """
        Check SSL certificate details - issuer, organization, validation level
        """
        try:
            parsed = urlparse(url)
            hostname = parsed.netloc or parsed.path.split('/')[0]
            
            if not hostname:
                return {'error': 'Invalid hostname', 'risk_score': 50}
            
            # Remove port if present
            hostname = hostname.split(':')[0]
            
            results = {
                'has_https': url.startswith('https://'),
                'certificate_info': {},
                'risk_score': 0,
                'warnings': []
            }
            
            if not results['has_https']:
                results['risk_score'] += 40
                results['warnings'].append('Site does not use HTTPS')
                return results
            
            try:
                # Get certificate
                context = ssl.create_default_context()
                with socket.create_connection((hostname, 443), timeout=5) as sock:
                    with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                        cert = ssock.getpeercert()
                        
                        # Safely extract subject and issuer information
                        # SSL certificate format: subject/issuer is a tuple of tuples like:
                        # ((('countryName', 'US'),), (('organizationName', 'Example Inc'),), (('commonName', 'example.com'),))
                        subject_dict = {}
                        issuer_dict = {}
                        
                        try:
                            subject = cert.get('subject', ())
                            if subject:
                                # subject is a tuple of tuples, each inner tuple is (('key', 'value'),)
                                for item in subject:
                                    if isinstance(item, tuple) and len(item) > 0:
                                        # item[0] is ('key', 'value')
                                        if isinstance(item[0], tuple) and len(item[0]) >= 2:
                                            key, value = item[0][0], item[0][1]
                                            subject_dict[key] = value
                        except Exception:
                            pass
                        
                        try:
                            issuer = cert.get('issuer', ())
                            if issuer:
                                for item in issuer:
                                    if isinstance(item, tuple) and len(item) > 0:
                                        if isinstance(item[0], tuple) and len(item[0]) >= 2:
                                            key, value = item[0][0], item[0][1]
                                            issuer_dict[key] = value
                        except Exception:
                            pass
                        
                        results['certificate_info'] = {
                            'subject': subject_dict,
                            'issuer': issuer_dict,
                            'version': cert.get('version'),
                            'not_before': cert.get('notBefore'),
                            'not_after': cert.get('notAfter')
                        }
                        
                        # Check certificate validity (with tolerant parsing)
                        not_after = cert.get('notAfter')
                        if not_after:
                            try:
                                expiry = datetime.strptime(not_after, '%b %d %H:%M:%S %Y %Z')
                            except Exception:
                                try:
                                    expiry = datetime.strptime(not_after, '%Y-%m-%dT%H:%M:%SZ')
                                except Exception:
                                    expiry = None
                            if expiry:
                                days_until_expiry = (expiry - datetime.now()).days
                                if days_until_expiry < 30:
                                    results['warnings'].append('Certificate expires soon')
                                    results['risk_score'] += 10

                        # Extract subject and issuer organization/commonName safely
                        issuer_org = results['certificate_info']['issuer'].get('organizationName', '')
                        issuer_cn = results['certificate_info']['issuer'].get('commonName', '')

                        subject_org = results['certificate_info']['subject'].get('organizationName', '')
                        subject_cn = results['certificate_info']['subject'].get('commonName', '')

                        # Determine certificate validation level
                        validation_level = 'DV'  # Default to Domain Validated
                        if subject_org:
                            validation_level = 'OV'  # Organization Validated
                        # Some libraries expose EV info in extensions or OID info - do a loose check
                        if 'EV' in str(cert.get('extensions', [])) or 'extendedValidation' in str(cert.get('issuer', '')):
                            validation_level = 'EV'  # Extended Validation

                        results['certificate_info']['validation_level'] = validation_level
                        results['certificate_info']['issuer_organization'] = issuer_org
                        results['certificate_info']['issuer_cn'] = issuer_cn
                        
                        # Extract domain from certificate
                        cert_domains = []
                        if subject_cn:
                            cert_domains.append(subject_cn)
                        
                        # Check SAN (Subject Alternative Names) if available
                        try:
                            san_list = cert.get('subjectAltName', [])
                            if san_list:
                                for ext in san_list:
                                    if isinstance(ext, tuple) and len(ext) >= 2:
                                        if ext[0] == 'DNS':
                                            cert_domains.append(ext[1])
                        except Exception:
                            pass
                        
                        results['certificate_info']['certificate_domains'] = cert_domains
                        results['certificate_info']['organization_name'] = subject_org
                        
                        # Validate certificate matches domain
                        parsed = urlparse(url)
                        check_domain = parsed.netloc.split(':')[0].lower()
                        if check_domain.startswith('www.'):
                            check_domain = check_domain[4:]
                        
                        domain_matches = any(
                            check_domain == cert_domain.lower() or 
                            cert_domain.lower().endswith('.' + check_domain)
                            for cert_domain in cert_domains
                        )
                        
                        if not domain_matches:
                            results['warnings'].append(
                                'Certificate domain does not match website domain'
                            )
                            results['risk_score'] += 25
                        
                        # Check for organization name (OV/EV certificates are more trustworthy)
                        if not subject_org:
                            results['warnings'].append(
                                'No organization name in certificate (DV certificate - less trustworthy)'
                            )
                            results['risk_score'] += 15
                        else:
                            results['certificate_info']['organization_verified'] = True
                            # Check if organization name seems legitimate
                            if len(subject_org) < 3 or subject_org.isdigit():
                                results['warnings'].append('Suspicious organization name in certificate')
                                results['risk_score'] += 10
                        
                        # Warn about DV certificates for financial/sensitive sites
                        if validation_level == 'DV':
                            # Check if this looks like a financial or sensitive site
                            sensitive_keywords = ['bank', 'secure', 'payment', 'login', 'account']
                            if any(keyword in check_domain for keyword in sensitive_keywords):
                                results['warnings'].append(
                                    'Domain Validated (DV) certificate on potentially sensitive site - '
                                    'consider OV/EV certificate for better trust'
                                )
                                results['risk_score'] += 5
                            
            except Exception as e:
                results['error'] = str(e)
                results['risk_score'] += 30
                results['warnings'].append('Could not verify SSL certificate')
            
            return results
            
        except Exception as e:
            return {'error': str(e), 'risk_score': 50}
    
    def check_whois(self, url: str) -> Dict:
        """
        Retrieve WHOIS data and analyze domain age and registration details
        """
        try:
            parsed = urlparse(url)
            domain = parsed.netloc or ''
            
            if not domain:
                return {'error': 'Invalid URL - no domain found', 'risk_score': 50}
            
            domain = domain.lower()
            
            if domain.startswith('www.'):
                domain = domain[4:]
            
            # Extract base domain
            parts = domain.split('.')
            if len(parts) >= 2:
                base_domain = '.'.join(parts[-2:])
            else:
                base_domain = domain
            
            results = {
                'domain': base_domain,
                'risk_score': 0,
                'warnings': [],
                'whois_data': {}
            }
            
            try:
                w = whois.whois(base_domain)
                
                if w:
                    results['whois_data'] = {
                        'domain_name': w.domain_name,
                        'registrar': w.registrar,
                        'creation_date': w.creation_date,
                        'expiration_date': w.expiration_date,
                        'updated_date': w.updated_date,
                        'name': w.name,
                        'organization': w.org,
                        'country': w.country,
                        'emails': w.emails
                    }
                    
                    # Check domain age
                    if w.creation_date:
                        if isinstance(w.creation_date, list):
                            creation_date = w.creation_date[0]
                        else:
                            creation_date = w.creation_date
                        
                        if isinstance(creation_date, datetime):
                            age_days = (datetime.now() - creation_date).days
                            
                            if age_days < 30:
                                results['warnings'].append(f'Domain is very new ({age_days} days old)')
                                results['risk_score'] += 30
                            elif age_days < 90:
                                results['warnings'].append(f'Domain is relatively new ({age_days} days old)')
                                results['risk_score'] += 15
                            
                            results['whois_data']['age_days'] = age_days
                    
                    # Check for privacy protection
                    if not w.name or 'privacy' in str(w.name).lower() or 'redacted' in str(w.name).lower():
                        results['warnings'].append('WHOIS data is privacy-protected or hidden')
                        results['risk_score'] += 10
                    
                    # Check registrar reputation
                    if w.registrar:
                        suspicious_registrars = ['namecheap', 'godaddy', 'name.com']
                        # Note: These are common, not necessarily bad, but often used by scammers
                        if any(sus in str(w.registrar).lower() for sus in suspicious_registrars):
                            results['risk_score'] += 5
                
            except Exception as e:
                # Handle various WHOIS exceptions
                error_str = str(e).lower()
                if 'no whois server' in error_str or 'not found' in error_str or 'no match' in error_str:
                    results['warnings'].append('WHOIS data not available or domain not registered')
                    results['risk_score'] += 20
                else:
                    results['error'] = str(e)
                    results['risk_score'] += 15
            
            return results
            
        except Exception as e:
            return {'error': str(e), 'risk_score': 50}
    
    def check_reputation(self, url: str, api_keys: Optional[Dict] = None) -> Dict:
        """
        Check URL against reputation services and blacklists
        """
        results = {
            'risk_score': 0,
            'warnings': [],
            'reputation_results': {}
        }
        
        api_keys = api_keys or {}
        
        # Google Safe Browsing API (requires API key)
        if api_keys.get('google_safe_browsing'):
            try:
                api_key = api_keys['google_safe_browsing']
                
                # Google Safe Browsing API v4
                api_url = f'https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}'
                
                payload = {
                    "client": {
                        "clientId": "fake-website-detector",
                        "clientVersion": "1.0"
                    },
                    "threatInfo": {
                        "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                        "platformTypes": ["ANY_PLATFORM"],
                        "threatEntryTypes": ["URL"],
                        "threatEntries": [{"url": url}]
                    }
                }
                
                response = requests.post(api_url, json=payload, timeout=5)
                if response.status_code == 200:
                    data = response.json()
                    if 'matches' in data and data['matches']:
                        results['reputation_results']['google_safe_browsing'] = 'THREAT DETECTED'
                        results['warnings'].append(
                            f"Google Safe Browsing flagged this URL: {data['matches'][0].get('threatType', 'Unknown threat')}"
                        )
                        results['risk_score'] += 50
                    else:
                        results['reputation_results']['google_safe_browsing'] = 'CLEAN'
                else:
                    results['reputation_results']['google_safe_browsing'] = f'API Error: {response.status_code}'
            except Exception as e:
                results['reputation_results']['google_safe_browsing'] = f'Error: {str(e)}'
        
        # VirusTotal API (requires API key)
        if api_keys.get('virustotal'):
            try:
                api_key = api_keys['virustotal']
                
                # First, submit URL for scanning
                vt_url = 'https://www.virustotal.com/vtapi/v2/url/report'
                params = {
                    'apikey': api_key,
                    'resource': url
                }
                
                response = requests.get(vt_url, params=params, timeout=10)
                if response.status_code == 200:
                    data = response.json()
                    if data.get('response_code') == 1:
                        positives = data.get('positives', 0)
                        total = data.get('total', 0)
                        
                        results['reputation_results']['virustotal'] = {
                            'positives': positives,
                            'total': total,
                            'scan_date': data.get('scan_date')
                        }
                        
                        if positives > 0:
                            results['warnings'].append(
                                f"VirusTotal flagged this URL: {positives}/{total} engines detected threats"
                            )
                            results['risk_score'] += min(40, positives * 5)
                        else:
                            results['reputation_results']['virustotal']['status'] = 'CLEAN'
                    else:
                        results['reputation_results']['virustotal'] = 'Not in database'
                else:
                    results['reputation_results']['virustotal'] = f'API Error: {response.status_code}'
            except Exception as e:
                results['reputation_results']['virustotal'] = f'Error: {str(e)}'
        
        # URLVoid check (free tier available)
        try:
            # Note: This is a placeholder - actual implementation would require API
            results['reputation_results']['urlvoid'] = 'API key required'
        except Exception as e:
            results['reputation_results']['urlvoid'] = f'Error: {str(e)}'
        
        # Basic checks we can do without API
        try:
            # Check if domain resolves
            parsed = urlparse(url)
            domain = parsed.netloc or ''
            
            if not domain:
                # Try to extract from path if netloc is empty
                domain = parsed.path.split('/')[0] if parsed.path else ''
            
            if domain:
                domain = domain.split(':')[0]
                try:
                    dns.resolver.resolve(domain, 'A')
                    results['reputation_results']['dns_resolution'] = 'Domain resolves'
                except Exception:
                    results['reputation_results']['dns_resolution'] = 'Domain does not resolve'
                    results['risk_score'] += 30
                    results['warnings'].append('Domain does not resolve')
            else:
                results['reputation_results']['dns_resolution'] = 'No domain found in URL'
                results['risk_score'] += 30
        except Exception as e:
            results['reputation_results']['dns_error'] = str(e)
        
        return results
    
    def inspect_content(self, url: str) -> Dict:
        """
        Inspect website content for phishing signs - poor spelling, low quality, etc.
        """
        results = {
            'risk_score': 0,
            'warnings': [],
            'content_analysis': {}
        }
        
        try:
            headers = {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
            }
            
            response = requests.get(url, headers=headers, timeout=10, allow_redirects=True)
            
            results['content_analysis'] = {
                'status_code': response.status_code,
                'content_length': len(response.content),
                'final_url': response.url,
                'redirects': len(response.history)
            }
            
            # Check for redirects (can be suspicious)
            if len(response.history) > 3:
                results['warnings'].append('Multiple redirects detected')
                results['risk_score'] += 15
            
            # Check content
            if response.status_code == 200:
                content = response.text.lower()
                
                # Check for common phishing keywords and phrases
                phishing_keywords = [
                    'verify your account',
                    'suspended account',
                    'urgent action required',
                    'click here immediately',
                    'your account will be closed',
                    'verify your identity',
                    'account verification required',
                    'security alert',
                    'unauthorized login attempt',
                    'update your payment information',
                    'confirm your password',
                    'your account has been compromised'
                ]
                
                found_keywords = []
                for keyword in phishing_keywords:
                    if keyword in content:
                        found_keywords.append(keyword)
                
                if found_keywords:
                    results['warnings'].append(
                        f'Suspicious phishing keywords found: {", ".join(found_keywords[:3])}'
                    )
                    results['risk_score'] += min(30, len(found_keywords) * 5)
                    results['content_analysis']['phishing_keywords_found'] = found_keywords
                
                # Check for poor spelling/grammar (common in phishing sites)
                common_misspellings = [
                    'recieve', 'seperate', 'occured', 'existance', 'accomodate',
                    'definately', 'neccessary', 'occassion'
                ]
                found_misspellings = [m for m in common_misspellings if m in content]
                if found_misspellings:
                    results['warnings'].append('Poor spelling detected (common in phishing sites)')
                    results['risk_score'] += 10
                    results['content_analysis']['spelling_errors'] = found_misspellings
                
                # Check for missing common elements (professional sites have these)
                missing_elements = []
                if 'contact' not in content and 'about' not in content:
                    missing_elements.append('contact/about page')
                if 'privacy' not in content and 'policy' not in content:
                    missing_elements.append('privacy policy')
                if 'terms' not in content and 'service' not in content:
                    missing_elements.append('terms of service')
                
                if missing_elements:
                    results['warnings'].append(
                        f'Missing standard website elements: {", ".join(missing_elements)}'
                    )
                    results['risk_score'] += len(missing_elements) * 5
                    results['content_analysis']['missing_elements'] = missing_elements
                
                # Check for low-quality indicators
                # Very short content (often a sign of a scam page)
                if len(content) < 500:
                    results['warnings'].append('Very short page content (possible scam page)')
                    results['risk_score'] += 15
                
                # Check for external resources (can indicate copied content)
                # Escape the netloc when building the negative lookahead to avoid regex issues
                host_escaped = re.escape(urlparse(url).netloc)
                external_links = len(re.findall(r'https?://(?!' + host_escaped + r')', content))
                if external_links > 20:
                    results['warnings'].append('Many external links detected (possible copied content)')
                    results['risk_score'] += 5
                    results['content_analysis']['external_links_count'] = external_links
                
                # Check for form elements (phishing sites often have login forms)
                form_count = len(re.findall(r'<form', content, re.IGNORECASE))
                input_count = len(re.findall(r'<input[^>]*type=["\'](password|email|text)["\']', content, re.IGNORECASE))
                
                if form_count > 0:
                    results['content_analysis']['form_count'] = form_count
                    results['content_analysis']['input_fields'] = input_count
                    if input_count > 3:
                        results['warnings'].append(
                            'Multiple input fields detected - be cautious entering personal information'
                        )
                        results['risk_score'] += 10
                
                # Check for broken or suspicious links
                link_pattern = r'href=["\']([^"\']+)["\']'
                links = re.findall(link_pattern, content)
                suspicious_links = []
                parsed_url = urlparse(url)
                url_netloc = parsed_url.netloc or ''
                
                for link in links[:20]:  # Check first 20 links
                    if link.startswith('http') and url_netloc and url_netloc not in link:
                        suspicious_links.append(link)
                
                if len(suspicious_links) > 10:
                    results['warnings'].append('Many external suspicious links detected')
                    results['risk_score'] += 5
                    results['content_analysis']['suspicious_links_count'] = len(suspicious_links)
                
            else:
                results['warnings'].append(f'HTTP status code: {response.status_code}')
                results['risk_score'] += 20
            
        except requests.exceptions.SSLError:
            results['warnings'].append('SSL verification failed')
            results['risk_score'] += 30
        except requests.exceptions.Timeout:
            results['warnings'].append('Request timed out')
            results['risk_score'] += 20
        except requests.exceptions.ConnectionError:
            results['warnings'].append('Connection error')
            results['risk_score'] += 25
        except Exception as e:
            results['error'] = str(e)
            results['risk_score'] += 15
        
        return results
    
    def comprehensive_analysis(self, url: str, api_keys: Optional[Dict] = None) -> Dict:
        """
        Perform comprehensive multi-factor analysis combining all checks
        """
        print(f"Analyzing URL: {url}")
        
        results = {
            'url': url,
            'timestamp': datetime.now().isoformat(),
            'domain_analysis': {},
            'ssl_analysis': {},
            'whois_analysis': {},
            'reputation_analysis': {},
            'content_analysis': {},
            'overall_risk_score': 0,
            'verdict': '',
            'recommendations': []
        }
        
        # Run all analyses
        print("1. Analyzing domain structure...")
        results['domain_analysis'] = self.analyze_domain_structure(url)
        
        print("2. Checking SSL certificate...")
        results['ssl_analysis'] = self.check_ssl_certificate(url)
        
        print("3. Retrieving WHOIS data...")
        results['whois_analysis'] = self.check_whois(url)
        
        print("4. Checking reputation...")
        results['reputation_analysis'] = self.check_reputation(url, api_keys)
        
        print("5. Inspecting content...")
        results['content_analysis'] = self.inspect_content(url)
        
        # Calculate overall risk score
        scores = [
            results['domain_analysis'].get('risk_score', 0),
            results['ssl_analysis'].get('risk_score', 0),
            results['whois_analysis'].get('risk_score', 0),
            results['reputation_analysis'].get('risk_score', 0),
            results['content_analysis'].get('risk_score', 0)
        ]
        
        # Calculate overall risk score safely (avoid division by zero)
        non_zero_scores = [s for s in scores if s > 0]
        if non_zero_scores:
            results['overall_risk_score'] = min(100, sum(scores) // len(non_zero_scores))
        else:
            results['overall_risk_score'] = 0
        
        # Determine verdict based on brand matching and risk score
        domain_verdict = results['domain_analysis'].get('verdict_type', 'unknown')
        is_original = results['domain_analysis'].get('is_original', False)
        matched_brand = results['domain_analysis'].get('matched_brand', None)
        official_domain = results['domain_analysis'].get('official_domain', None)
        
        # Set final verdict
        if is_original:
            results['verdict'] = f'✅ ORIGINAL WEBSITE - This is the official {matched_brand} website'
            results['is_original'] = True
            # Lower risk score for original websites
            if results['overall_risk_score'] > 20:
                results['overall_risk_score'] = max(0, results['overall_risk_score'] - 20)
        elif domain_verdict == 'fake' and matched_brand:
            results['verdict'] = f'🚨 FAKE WEBSITE - This domain is impersonating {matched_brand}! Official domain: {official_domain}'
            results['is_original'] = False
            # Increase risk score for fake websites
            if results['overall_risk_score'] < 70:
                results['overall_risk_score'] = min(100, results['overall_risk_score'] + 30)
        elif results['overall_risk_score'] >= 70:
            results['verdict'] = '🚨 HIGH RISK - Likely fraudulent or phishing site'
            results['is_original'] = False
        elif results['overall_risk_score'] >= 40:
            results['verdict'] = '⚠️ MODERATE RISK - Exercise caution'
            results['is_original'] = False
        elif results['overall_risk_score'] >= 20:
            results['verdict'] = '⚠️ LOW RISK - Some concerns detected'
            results['is_original'] = False
        else:
            results['verdict'] = '✅ LOW RISK - Appears legitimate'
            results['is_original'] = True
        
        # Add brand information
        results['matched_brand'] = matched_brand
        results['official_domain'] = official_domain
        
        # Generate recommendations
        if results['overall_risk_score'] >= 40:
            results['recommendations'].append('Do not enter personal information on this site')
            results['recommendations'].append('Verify the URL with the official company website')
            results['recommendations'].append('Use a password manager to avoid phishing')
        
        if not results['ssl_analysis'].get('has_https'):
            results['recommendations'].append('Never enter passwords on non-HTTPS sites')
        
        if results['whois_analysis'].get('whois_data', {}).get('age_days', 365) < 90:
            results['recommendations'].append('Be cautious of very new domains')
        
        return results


def get_safety_precautions() -> List[str]:
    """
    Return safety precautions for investigating suspicious URLs
    """
    return [
        "Never click suspicious links directly - use URL scanners instead",
        "Use online tools like VirusTotal, URLVoid, or urlscan.io to check URLs",
        "If you must visit a suspicious site, use a virtual machine or isolated browser",
        "Enable browser security features and use ad blockers",
        "Verify URLs by typing them manually or using bookmarks",
        "Check for HTTPS and valid SSL certificates",
        "Look for spelling errors or unusual domain patterns",
        "When in doubt, don't click - contact the company directly to verify",
        "Use browser extensions that warn about suspicious sites",
        "Keep your browser and security software updated"
    ]

