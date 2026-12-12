import re


def analyze_password(password):

    score = 0
    recommendations = []

    # ==========================================
    # 1. COMMON PASSWORD DETECTION
    # ==========================================

    common_passwords = {
        "password",
        "admin",
        "qwerty",
        "123456",
        "password123",
        "welcome",
        "letmein",
        "admin123",
        "12345678",
        "iloveyou",
    }

    is_common = password.lower() in common_passwords

    if is_common:
        recommendations.append("Avoid commonly used passwords.")

    # ==========================================
    # 2. PASSWORD LENGTH VALIDATION
    # ==========================================

    password_length = len(password)

    if password_length >= 12:
        score += 25
    else:
        recommendations.append("Use at least 12 characters.")

    # ==========================================
    # 3. UPPERCASE DETECTION
    # ==========================================

    if re.search(r"[A-Z]", password):
        score += 15
    else:
        recommendations.append("Add uppercase letters.")

    # ==========================================
    # 4. LOWERCASE DETECTION
    # ==========================================

    if re.search(r"[a-z]", password):
        score += 15
    else:
        recommendations.append("Add lowercase letters.")

    # ==========================================
    # 5. NUMBER DETECTION
    # ==========================================

    if re.search(r"[0-9]", password):
        score += 15
    else:
        recommendations.append("Include numbers.")

    # ==========================================
    # 6. SPECIAL CHARACTER DETECTION
    # ==========================================

    if re.search(r"[^A-Za-z0-9]", password):
        score += 15
    else:
        recommendations.append("Include special characters.")

    # ==========================================
    # 7. EXTRA LENGTH BONUS
    # ==========================================

    if password_length >= 16:
        score += 15

    # ==========================================
    # 8. PREDICTABLE PATTERN DETECTION
    # ==========================================

    predictable_patterns = [
        "123456",
        "abcdef",
        "qwerty",
        "password",
        "111111",
        "654321",
    ]

    lower_password = password.lower()

    has_predictable_pattern = any(
        pattern in lower_password for pattern in predictable_patterns
    )

    has_repeated_characters = bool(re.search(r"(.)\1{3,}", password))

    if has_predictable_pattern:

        recommendations.append("Avoid predictable sequences and patterns.")

        score -= 20

    elif has_repeated_characters:

        recommendations.append("Avoid repeating the same character multiple times.")

        score -= 15

    # ==========================================
    # 9. COMMON PASSWORD PENALTY
    # ==========================================

    if is_common:
        score -= 30

    # ==========================================
    # 10. FINAL SCORE VALIDATION
    # ==========================================

    score = max(0, min(score, 100))

    # ==========================================
    # 11. PASSWORD STRENGTH CLASSIFICATION
    # ==========================================

    if score >= 80:
        strength = "STRONG"

    elif score >= 50:
        strength = "MEDIUM"

    else:
        strength = "WEAK"

    # ==========================================
    # 12. RETURN SECURITY ANALYSIS
    # ==========================================

    return {"score": score, "strength": strength, "recommendations": recommendations}
