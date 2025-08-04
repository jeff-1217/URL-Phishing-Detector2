import re
from urllib.parse import urlparse

def is_homograph(hostname):
    # Simple check for common homograph attacks (e.g., using Cyrillic 'а' instead of Latin 'a')
    # This is a basic example; real detection would be more advanced
    suspicious_unicode = [
        '\u0430', # Cyrillic a
        '\u03BF', # Greek omicron
        '\u0435', # Cyrillic e
        '\u0406', # Cyrillic I
        '\u0131', # Latin small dotless i
    ]
    for char in suspicious_unicode:
        if char in hostname:
            return True
    return False

def has_excessive_repetition(s):
    # Check for 4+ repeated characters
    return bool(re.search(r'(.)\1{3,}', s))

def lexical_score(url: str) -> dict:
    """
    Returns a dictionary with lexical features, risk score, and explanations for risky features.
    """
    features = {}
    explanations = []
    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    scheme = parsed.scheme or ""
    port = parsed.port
    path = parsed.path or ""
    query = parsed.query or ""

    # Feature: length of URL
    features['length'] = len(url)
    # Feature: count of digits
    features['digits'] = sum(c.isdigit() for c in url)
    # Feature: count of special chars
    features['special_chars'] = sum(1 for c in url if not c.isalnum())
    # Feature: number of subdomains
    features['subdomains'] = hostname.count('.')
    # Detect IP address
    features['is_ip'] = bool(re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", hostname))
    # Feature: presence of '@' symbol
    features['has_at'] = '@' in url
    if features['has_at']:
        explanations.append("URL contains '@' symbol, which is often used in phishing URLs.")
    # Feature: suspicious keywords (expanded)
    suspicious_keywords = [
        'login', 'secure', 'update', 'verify', 'account', 'bank', 'paypal', 'signin', 'confirm',
        'webscr', 'ebayisapi', 'wp', 'admin', 'wp-login', 'wp-admin', 'mail', 'invoice', 'billing',
        'password', 'user', 'auth', 'support', 'help', 'alert', 'service', 'client', 'connect',
        'dropbox', 'drive', 'onedrive', 'icloud', 'apple', 'amazon', 'facebook', 'google', 'microsoft',
        'outlook', 'office', 'gov', 'tax', 'refund', 'bonus', 'gift', 'prize', 'winner', 'free', 'promo'
    ]
    features['suspicious_keywords'] = [kw for kw in suspicious_keywords if kw in url.lower()]
    if features['suspicious_keywords']:
        explanations.append(f"Suspicious keywords found: {', '.join(features['suspicious_keywords'])}.")
    # Feature: HTTPS usage
    features['uses_https'] = scheme == 'https'
    if not features['uses_https']:
        explanations.append("URL does not use HTTPS.")
    # Feature: hyphens in domain
    features['hyphens_in_domain'] = hostname.count('-')
    if features['hyphens_in_domain'] > 2:
        explanations.append("Domain contains multiple hyphens, which is suspicious.")
    # Feature: risky TLD
    risky_tlds = ['.tk', '.ml', '.ga', '.cf', '.gq', '.ru', '.cn', '.su', '.top', '.work', '.xyz', '.pw', '.info']
    tld = '.' + hostname.split('.')[-1] if '.' in hostname else ''
    features['risky_tld'] = tld in risky_tlds
    if features['risky_tld']:
        explanations.append(f"TLD '{tld}' is commonly used in phishing URLs.")
    # Feature: homograph attack
    features['homograph'] = is_homograph(hostname)
    if features['homograph']:
        explanations.append("Domain may contain lookalike (homograph) characters.")
    # Feature: excessive repetition
    features['excessive_repetition'] = has_excessive_repetition(hostname)
    if features['excessive_repetition']:
        explanations.append("Domain contains excessive repetition of characters.")
    # Feature: uncommon port
    features['uncommon_port'] = port not in (None, 80, 443)
    if features['uncommon_port']:
        explanations.append(f"URL uses uncommon port: {port}.")
    # Feature: suspicious/long path or query
    features['long_path'] = len(path) > 30 or len(query) > 50
    if features['long_path']:
        explanations.append("URL has a very long path or query, which is suspicious.")

    # Weighted risk scoring
    score = 0
    # Assign weights (out of 100)
    weights = {
        'length': 8,
        'digits': 5,
        'special_chars': 5,
        'subdomains': 7,
        'is_ip': 10,
        'has_at': 10,
        'suspicious_keywords': 15,
        'uses_https': 8,
        'hyphens_in_domain': 5,
        'risky_tld': 8,
        'homograph': 8,
        'excessive_repetition': 6,
        'uncommon_port': 5,
        'long_path': 5
    }
    if features['length'] > 75: score += weights['length']
    if features['digits'] > 5: score += weights['digits']
    if features['special_chars'] > 10: score += weights['special_chars']
    if features['subdomains'] > 3: score += weights['subdomains']
    if features['is_ip']: score += weights['is_ip']
    if features['has_at']: score += weights['has_at']
    if len(features['suspicious_keywords']) > 0: score += weights['suspicious_keywords']
    if not features['uses_https']: score += weights['uses_https']
    if features['hyphens_in_domain'] > 2: score += weights['hyphens_in_domain']
    if features['risky_tld']: score += weights['risky_tld']
    if features['homograph']: score += weights['homograph']
    if features['excessive_repetition']: score += weights['excessive_repetition']
    if features['uncommon_port']: score += weights['uncommon_port']
    if features['long_path']: score += weights['long_path']
    features['risk_score'] = min(score, 100)
    features['explanations'] = explanations
    return features