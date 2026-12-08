import os
import json
from datetime import datetime, timezone


def load_history(filepath):
    # Return an empty list when the history file does not exist yet.
    if not os.path.exists(filepath):
        return []

    with open(filepath, "r") as file:
        return json.load(file)


def add_to_history(history, summary, keep):
    if history:
        # Use the newest run number because old entries may have been trimmed.
        run_number = history[-1]["run"] + 1
    else:
        run_number = 1

    entry = {
        "run": run_number,
        "passed": summary["passed"],
        "failed": summary["failed"],
        "critical_accounts": summary["critical_accounts"]
    }

    history.append(entry)

    # Keep only the newest entries allowed by the policy.
    return history[-keep:]


def save_history(history, filepath):
    with open(filepath, "w") as file:
        json.dump(history, file, indent=2)


def save_summary(summary, filepath):
    with open(filepath, "w") as file:
        json.dump(summary, file, indent=2)

def load_summary(filepath):
    with open(filepath, "r") as file:
        return json.load(file)

policy = {
    "min_length": 8,
    "strong_length": 15,
    "max_rotation_months": 12,
    "good_rotation_months": 6,
    "require_digit": True,
    "check_breach_list": True,
    "history_runs": 3
}

AUDIT_LOG = "audit_log.jsonl"

def log_check(name, username, result, log_path):
    """Append one check result to the audit log."""

    entry = {
        "time": datetime.now(timezone.utc).isoformat(),
        "check": name,
        "username": username,
        "result": result
    }

    # UTC provides a consistent timezone for comparing audit timestamps.
    # Append mode adds a new entry without deleting existing entries.
    with open(log_path, "a") as file:
        file.write(json.dumps(entry) + "\n")

def read_audit_log(log_path):
    """Read the audit log and return its entries oldest first."""

    entries = []

    with open(log_path, "r") as file:
        for line in file:
            line = line.strip()

            # Skip blank lines in the audit log.
            if line == "":
                continue

            entries.append(json.loads(line))

    return entries

def write_report(report_lines, filepath):
    """Write each string in report_lines to the file as one line."""

    # Use with to automatically close the file after writing.
    with open(filepath, "w") as f:
        for line in report_lines:
            f.write(line + "\n")


def load_credentials(filepath):
    """Read credentials and return a list of dictionaries."""
    credentials = []

    with open(filepath, "r") as f:
        for line in f:
            line = line.strip()

            # Skip blank lines so they are not treated as credentials.
            if line == "":
                continue

            fields = line.split(",")

            credentials.append({
                "account": fields[0].strip(),
                "username": fields[1].strip(),
                "password": fields[2].strip(),
                "rotation_interval": int(fields[3].strip())
            })

    return credentials

def is_valid_account_name(name):
    """Return True if the account name contains only permitted characters."""

    # The 30-character limit catches most planted text because
    # legitimate account names are generally much shorter.
    if len(name) > 30:
        return False

    for character in name:
        if not (character.isalnum() or character in " -"):
            return False

    return True


def measure_validator(filepath):
    """Measure how effectively the account-name validator blocks planted names."""

    tested = 0
    blocked = 0
    got_through = []

    with open(filepath, "r") as file:
        for line in file:
            name = line.strip()

            # Skip blank lines because they are not planted account names.
            if name == "":
                continue

            tested += 1

            if is_valid_account_name(name):
                # Keep the actual names, not just a count, so we can identify
                # which planted names bypassed the validator.
                got_through.append(name)
            else:
                blocked += 1

    # round() converts the percentage to the nearest whole number.
    percent_blocked = round(100 * blocked / tested) if tested > 0 else 0

    return {
        "tested": tested,
        "blocked": blocked,
        "percent_blocked": percent_blocked,
        "got_through": got_through
    }


def find_planted_lines(filepath):
    """Find account names that do not meet the plain-name rules."""

    suspicious_lines = []

    with open(filepath, "r") as file:
        for line_number, line in enumerate(file, start=1):

            # Blank lines are counted so line numbers match a text editor.
            line = line.strip()

            if line == "":
                continue

            account = line.split(",")[0].strip()

            if not is_valid_account_name(account):
                suspicious_lines.append({
                    "line": line_number,
                    "account": account
                })

    return suspicious_lines

def load_breached(filepath):
    """Read the breached password file and return a list of passwords."""
    known_breached = []

    with open(filepath, "r") as f:
        for line in f:
            line = line.strip()

            if line != "":
                known_breached.append(line)

    return known_breached


def check_breach(password, known_breached):
    """Return True if the password is not in the breach list."""
    return password not in known_breached

def breach_verdicts(username, credentials, known_breached):
    results = {
        "username": username,
        "accounts": []
    }

    # Find credentials belonging to the requested username.
    for credential in credentials:
        if credential["username"] == username:

            # Reverse check_breach because it returns True when a password is NOT breached.
            on_breach_list = not check_breach(
                credential["password"],
                known_breached
            )

            # Leave out the password to protect sensitive credential information.
            results["accounts"].append({
                "account": credential["account"],
                "on_breach_list": on_breach_list
            })

    return results

def check_length(password, policy):
    """Check password length and return a Boolean and verdict."""
    password_length = len(password)

    if password_length < policy["min_length"]:
        length_verdict = "CRITICAL -- below minimum length"
        length_ok = False

    elif password_length < policy["strong_length"]:
        length_verdict = "MODERATE -- meets minimum but falls short of NIST recommendations"
        length_ok = False

    else:
        length_verdict = "STRONG -- meets NIST recommendations"
        length_ok = True

    return length_ok, length_verdict


def check_digit(password):
    """Return True if the password contains a digit."""
    for character in password:
        if character.isdigit():
            return True

    return False


def check_username(password, username):
    """Return True if the password differs from the username."""
    return password != username


def check_rotation(rotation_interval, policy):
    """Check the rotation interval and return a Boolean and verdict."""

    if rotation_interval <= 0:
        return False, "CRITICAL -- rotation interval must be positive"

    if rotation_interval > policy["max_rotation_months"]:
        rotation_ok = False
        rotation_verdict = (
            "CRITICAL -- rotation interval exceeds maximum"
        )
    elif rotation_interval <= policy["good_rotation_months"]:
        rotation_ok = True
        rotation_verdict = (
            "GOOD -- rotation interval is within recommended range"
        )
    else:
        rotation_ok = True
        rotation_verdict = (
            "ACCEPTABLE -- rotation interval within recommended range"
        )

    return rotation_ok, rotation_verdict

def length_verdicts(username, credentials, known_breached):
    results = {
        "username": username,
        "accounts": []
    }

    for credential in credentials:
        if credential["username"] == username:

            long_enough, length_verdict = check_length(
                credential["password"],
                policy
            )

            results["accounts"].append({
                "account": credential["account"],
                "long_enough": long_enough
            })

    return results


def rotation_verdicts(username, credentials, known_breached):
    results = {
        "username": username,
        "accounts": []
    }

    for credential in credentials:
        if credential["username"] == username:

            rotation_ok, rotation_verdict = check_rotation(
                credential["rotation_interval"],
                policy
            )

            results["accounts"].append({
                "account": credential["account"],
                "rotation_months": credential["rotation_interval"],
                "rotation_ok": rotation_ok
            })

    return results

CHECK_NAMES = [
    "check_breach",
    "check_length",
    "check_rotation"
]

def run_check(name, username, credentials, known_breached):

    if name == "check_breach":
        result = breach_verdicts(
            username,
            credentials,
            known_breached
        )

    elif name == "check_length":
        result = length_verdicts(
            username,
            credentials,
            known_breached
        )

    elif name == "check_rotation":
        result = rotation_verdicts(
            username,
            credentials,
            known_breached
        )

    else:
        result = {"error": "unknown check"}

    # Logging here records every requested check, including refused names,
    # instead of relying on individual verdict functions to log themselves.
    log_check(name, username, result, AUDIT_LOG)

    return result

def print_audit_report(
    account, username, password_length, length_score,
    rotation_interval, rotation_count, length_verdict,
    has_digit, not_username, rotation_verdict,
    not_breached, overall_pass, report_lines
):
    """Add the formatted password-audit report to report_lines."""

    report_lines.append("===============================")
    report_lines.append("    PASSWORD AUDIT REPORT")
    report_lines.append("===============================")
    report_lines.append("Account: " + account)
    report_lines.append("Username: " + username)
    report_lines.append(
        "Password Length: " + str(password_length) + " characters"
    )
    report_lines.append("Length Score: " + str(length_score) + " points")
    report_lines.append(
        "Rotation Interval: " + str(rotation_interval) + " months"
    )
    report_lines.append("Rotations (3 yr): " + str(rotation_count))
    report_lines.append("--------------------------------")
    report_lines.append("Length Verdict: " + length_verdict)
    report_lines.append(
        "Digit Found: YES" if has_digit else "Digit Found: NO"
    )
    report_lines.append(
        "Username Match: NO"
        if not_username
        else "Username Match: CRITICAL -- password must not match username"
    )
    report_lines.append(
        "Breach Check: "
        + (
            "PASS -- password is not in known breach list"
            if not_breached
            else "CRITICAL -- password found in known breach list"
        )
    )
    report_lines.append("Rotation Verdict: " + rotation_verdict)
    report_lines.append("--------------------------------")
    report_lines.append(
        "OVERALL: PASS -- password meets all checked criteria"
        if overall_pass
        else "OVERALL: FAIL -- see findings above"
    )
    report_lines.append("================================")


def audit_password(
    account, username, password, rotation_interval,
    known_breached, policy, report_lines
):
    """Build an audit report and return passed, failed, and critical counters."""

    length_ok, length_verdict = check_length(password, policy)
    has_digit = check_digit(password)
    not_username = check_username(password, username)
    rotation_ok, rotation_verdict = check_rotation(
        rotation_interval, policy
    )

    # Check if the password is in the known breach list, if that check is enabled in the policy.
    if policy["check_breach_list"]:
        not_breached_ok = check_breach(password, known_breached)
    else:
        not_breached_ok = True

    password_length = len(password)
    length_score = password_length * 10

    if rotation_interval > 0:
        rotation_count = 36 // rotation_interval
    else:
        rotation_count = 0

    digit_ok = has_digit or not policy["require_digit"]

    overall_pass = (
        length_ok
        and digit_ok
        and not_username
        and rotation_ok
        and not_breached_ok
    )

    critical = (
        (not length_ok and password_length < policy["min_length"])
        or rotation_interval <= 0
        or (
            not rotation_ok
            and rotation_interval > policy["max_rotation_months"]
        )
        or (not not_username)
        or (not not_breached_ok)
    )

    print_audit_report(
        account,
        username,
        password_length,
        length_score,
        rotation_interval,
        rotation_count,
        length_verdict,
        has_digit,
        not_username,
        rotation_verdict,
        not_breached_ok,
        overall_pass,
        report_lines
    )

    return (
        1 if overall_pass else 0,
        0 if overall_pass else 1,
        1 if critical else 0
    )

if __name__ == "__main__":

    # Find the folder containing this Python script.
    base_dir = os.path.dirname(os.path.abspath(__file__))

    # Set the paths for all input and output files.
    credentials_path = os.path.join(base_dir, "credentials.txt")
    breached_path = os.path.join(base_dir, "breached.txt")
    report_path = os.path.join(base_dir, "report.txt")
    summary_path = os.path.join(base_dir, "audit_summary.json")
    history_path = os.path.join(base_dir, "audit_history.json")

    # Load the input files.
    credentials = load_credentials(credentials_path)
    known_breached = load_breached(breached_path)

    # Create the list that stores the report.
    report_lines = []

    report_lines.append(
        "DEBUG - Credentials loaded: " + str(len(credentials))
    )

    # Initialize the batch summary counters.
    summary = {
        "total": 0,
        "passed": 0,
        "failed": 0,
        "critical": 0,
        "failed_accounts": [],
        "critical_accounts": []
    }

    # Audit each credential and collect its report.
    for cred in credentials:
        passed, failed, critical = audit_password(
            cred["account"],
            cred["username"],
            cred["password"],
            cred["rotation_interval"],
            known_breached,
            policy,
            report_lines
        )

        summary["total"] += 1
        summary["passed"] += passed
        summary["failed"] += failed
        summary["critical"] += critical

        if failed:
            summary["failed_accounts"].append(cred["account"])

        if critical:
            summary["critical_accounts"].append(cred["account"])

    # Add the batch summary to the same report.
    report_lines.append("")
    report_lines.append("========================================")
    report_lines.append("       BATCH AUDIT SUMMARY")
    report_lines.append("========================================")
    report_lines.append(
        "Credentials audited: " + str(summary["total"])
    )
    report_lines.append("Passed:              " + str(summary["passed"]))
    report_lines.append("Failed:              " + str(summary["failed"]))
    report_lines.append("----------------------------------------")
    report_lines.append(
        "Failed accounts:     " + ", ".join(summary["failed_accounts"])
    )
    report_lines.append(
        "Critical flags:      " + str(summary["critical"])
    )
    report_lines.append(
        "Critical accounts:   " + ", ".join(summary["critical_accounts"])
    )
    report_lines.append("========================================")

    # Print and save the same report lines.
    for line in report_lines:
        print(line)

    # Save the report in the same folder as this script.
    write_report(report_lines, report_path)
    save_summary(summary, summary_path)

    history = load_history(history_path)
    history = add_to_history(
        history, summary, policy["history_runs"]
    )
    save_history(history, history_path)

    # Generate breach verdicts for jsmith
    verdicts = breach_verdicts("jsmith", credentials, known_breached)

    # Print verdicts as formatted JSON
    print(json.dumps(verdicts, indent=2))

    
    # Save verdicts to breach_check.json
    with open("breach_check.json", "w") as file:
        json.dump(verdicts, file, indent=2)

    # Generate all three checks for jsmith
    all_checks = {}

    for name in CHECK_NAMES:
        all_checks[name] = run_check(
            name,
            "jsmith",
            credentials,
            known_breached
        )

    # Save all checks to all_checks.json
    with open("all_checks.json", "w") as file:
        json.dump(all_checks, file, indent=2)

    # Count all entries currently stored in the audit log.
    audit_entries = read_audit_log(AUDIT_LOG)

    print(
        "audit_log.jsonl holds "
        + str(len(audit_entries))
        + " entries"
    )

    # The actual password audit still reads only credentials.txt.
    # attack_credentials.txt is used separately to demonstrate detection.

    suspicious = {
        "credentials.txt": find_planted_lines(credentials_path),
        "attack_credentials.txt": find_planted_lines(
            os.path.join(base_dir, "attack_credentials.txt")
        )
    }

    suspicious_path = os.path.join(
        base_dir, "suspicious_lines.json"
    )

    with open(suspicious_path, "w") as file:
        json.dump(suspicious, file, indent=2)

    # Measure how many planted account names bypass the validator.
    defense_report = measure_validator(
        os.path.join(base_dir, "attacks.txt")
    )

    # Save the validator defense report.
    defense_report_path = os.path.join(
        base_dir, "defense_report.json"
    )

    with open(defense_report_path, "w") as file:
        json.dump(defense_report, file, indent=2)