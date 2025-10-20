# password_checker.py
"""Password Strength Checker

Usage:
    python password_checker.py <password1> [password2 ...]

Provides a score (0-100) and a breakdown of rule checks and suggestions.
"""
import re
import sys
import math

COMMON_PASSWORDS = {
    'password','123456','12345678','qwerty','abc123','letmein','monkey','dragon',
    'iloveyou','admin','welcome','login','passw0rd'
}

SPECIAL_CHARS = r"!@#$%^&*()-_=+[]{}|;:',.<>/?`~\"\\\""

def estimate_shannon_entropy(pw: str) -> float:
    # Shannon entropy per character
    if not pw:
        return 0.0
    from collections import Counter
    counts = Counter(pw)
    length = len(pw)
    ent = 0.0
    for c in counts:
        p = counts[c] / length
        ent -= p * math.log2(p)
    # total entropy is per-char entropy * length
    return ent * length

def check_rules(pw: str) -> dict:
    results = {}
    results['length'] = len(pw)
    results['has_lower'] = bool(re.search(r'[a-z]', pw))
    results['has_upper'] = bool(re.search(r'[A-Z]', pw))
    results['has_digit'] = bool(re.search(r'\\d', pw))
    results['has_special'] = bool(re.search(r'[{}]'.format(re.escape(SPECIAL_CHARS)), pw))
    results['no_spaces'] = ' ' not in pw
    results['not_common'] = pw.lower() not in COMMON_PASSWORDS
    # repeated sequences (e.g., 'aaaa','ababab')
    results['no_repeated_sequence'] = not bool(re.search(r'(..+)\\1', pw))
    # sequential chars (3+ increasing or decreasing)
    seq = False
    pw_lower = pw.lower()
    for i in range(len(pw_lower)-2):
        a,b,c = pw_lower[i], pw_lower[i+1], pw_lower[i+2]
        if ord(b) - ord(a) == 1 and ord(c) - ord(b) == 1:
            seq = True
        if ord(a) - ord(b) == 1 and ord(b) - ord(c) == 1:
            seq = True
    results['no_sequential_3'] = not seq
    results['entropy'] = round(estimate_shannon_entropy(pw),2)
    return results

def score_password(pw: str) -> dict:
    r = check_rules(pw)
    score = 0
    reasons = []
    # length scoring
    if r['length'] >= 12:
        score += 25
    elif r['length'] >= 10:
        score += 15
    elif r['length'] >= 8:
        score += 8
    else:
        score += 0
        reasons.append('Too short (min 8 recommended)')
    # character variety
    variety = sum([r['has_lower'], r['has_upper'], r['has_digit'], r['has_special']])
    score += variety * 10  # up to 40
    if variety < 3:
        reasons.append('Use a mix of upper, lower, digits, and special chars')
    # spaces good? discourage spaces? we'll allow but not count
    if not r['no_spaces']:
        reasons.append('Avoid spaces in passwords for compatibility')
    # common password check
    if not r['not_common']:
        reasons.append('Avoid common passwords')
        score -= 30
    # repeated sequences or sequential characters
    if not r['no_repeated_sequence']:
        reasons.append('Avoid repeated sequences like "abab" or "aaaa"')
        score -= 10
    if not r['no_sequential_3']:
        reasons.append('Avoid sequential characters like "abc" or "321"')
        score -= 10
    # entropy adjustment
    if r['entropy'] >= 60:
        score += 25
    elif r['entropy'] >= 40:
        score += 10
    elif r['entropy'] >= 20:
        score += 2
    else:
        reasons.append('Low entropy (predictable patterns)')
    # clamp score 0-100
    score = max(0, min(100, score))
    strength = 'Very Weak'
    if score >= 80:
        strength = 'Very Strong'
    elif score >= 60:
        strength = 'Strong'
    elif score >= 40:
        strength = 'Moderate'
    elif score >= 20:
        strength = 'Weak'
    else:
        strength = 'Very Weak'
    return {
        'password': pw,
        'score': score,
        'strength': strength,
        'reasons': reasons,
        'details': r
    }

def pretty_print(result: dict):
    print(f"Password: {result['password']}")
    print(f"Score: {result['score']} / 100    Strength: {result['strength']}")
    print('Reasons / Suggestions:')
    if result['reasons']:
        for r in result['reasons']:
            print(' - ' + r)
    else:
        print(' - Looks good!')
    print('\nDetails:')
    d = result['details']
    print(f" length: {d['length']}, lower: {d['has_lower']}, upper: {d['has_upper']}, digit: {d['has_digit']}, special: {d['has_special']}")
    print(f" entropy (bits): {d['entropy']}")

if __name__ == '__main__':
    if len(sys.argv) > 1:
        for pw in sys.argv[1:]:
            r = score_password(pw)
            pretty_print(r)
            print('\n' + '-'*40 + '\n')
    else:
        # interactive prompt
        try:
            while True:
                pw = input('Enter password to check (or blank to exit): ').strip()
                if pw == '':
                    break
                r = score_password(pw)
                pretty_print(r)
                print('-'*40)
        except KeyboardInterrupt:
            print('\nExiting...')
