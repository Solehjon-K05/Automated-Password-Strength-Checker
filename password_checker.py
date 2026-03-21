import re
import logging
import math
import os
from datetime import datetime

# ==============================
# Logging Configuration
# ==============================
logging.basicConfig(
    filename="password_checker.log",
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)

# ==============================
# Load Common Weak Passwords
# ==============================
def load_common_passwords(file_path="common_passwords.txt"):
    if os.path.exists(file_path):
        with open(file_path, "r") as f:
            return set(line.strip().lower() for line in f)
    return {"123456", "password", "qwerty", "abc123", "admin"}

common_passwords = load_common_passwords()

# ==============================
# Entropy Calculator
# ==============================
def calculate_entropy(password):
    charset_size = 0

    if re.search(r"[a-z]", password):
        charset_size += 26
    if re.search(r"[A-Z]", password):
        charset_size += 26
    if re.search(r"[0-9]", password):
        charset_size += 10
    if re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
        charset_size += 32

    if charset_size == 0:
        return 0

    entropy = len(password) * math.log2(charset_size)
    return round(entropy, 2)

# ==============================
# Password Strength + Policy Check
# ==============================
def evaluate_password(password):
    reasons = []
    score = 0

    # ---- POLICY CHECKS (Flowchart Enforcement) ----

    # Minimum Length
    if len(password) < 8:
        reasons.append("Must be at least 8 characters long")
    elif len(password) >= 12:
        score += 2
    else:
        score += 1

    # Uppercase
    if re.search(r"[A-Z]", password):
        score += 1
    else:
        reasons.append("Must include at least one uppercase letter")

    # Lowercase
    if re.search(r"[a-z]", password):
        score += 1
    else:
        reasons.append("Must include at least one lowercase letter")

    # Numbers
    if re.search(r"[0-9]", password):
        score += 1
    else:
        reasons.append("Must include at least one number")

    # Special Characters
    if re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
        score += 1
    else:
        reasons.append("Must include at least one special character")

    # Common Password Check
    if password.lower() in common_passwords:
        reasons.append("Password is too common")

    # ---- ENTROPY CALCULATION ----
    entropy = calculate_entropy(password)

    # ---- STRENGTH CLASSIFICATION ----
    if score <= 2:
        strength = "Weak"
    elif score <= 4:
        strength = "Moderate"
    elif score <= 6:
        strength = "Strong"
    else:
        strength = "Very Strong"

    return {
        "reasons": reasons,
        "entropy": entropy,
        "strength": strength
    }

# ==============================
# Main Flowchart Process
# ==============================
def main():
    print("=== Enterprise Password Validation System ===")

    # A → B → C
    password = input("Enter your password: ")

    # D (Strength Check)
    result = evaluate_password(password)

    # K (All Criteria Met?)
    if not result["reasons"]:
        # YES → L
        print("\n✅ Password Accepted")
        print("Strength Level:", result["strength"])
        print("Estimated Entropy:", result["entropy"], "bits")

        # N (Log Accepted)
        logging.info(
            f"ACCEPTED | Strength: {result['strength']} | Entropy: {result['entropy']} bits"
        )

    else:
        # NO → M
        print("\n❌ Password Rejected")
        print("Password too weak. Requirements not met:")
        for reason in result["reasons"]:
            print("-", reason)

        print("\nStrength Level:", result["strength"])
        print("Estimated Entropy:", result["entropy"], "bits")

        # Q (Log Rejected with reason)
        logging.warning(
            f"REJECTED | Reasons: {', '.join(result['reasons'])} | "
            f"Strength: {result['strength']} | Entropy: {result['entropy']} bits"
        )

    # R (End Process)
    print("\nProcess Complete.")

if __name__ == "__main__":
    main()