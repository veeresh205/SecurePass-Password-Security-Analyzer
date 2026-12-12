# ==========================================
# SECUREPASS - FLASK BACKEND
# Secure Password Analysis API
# ==========================================

from flask import Flask, request, jsonify, render_template
from werkzeug.exceptions import RequestEntityTooLarge

from backend.analyzer import analyze_password

# ==========================================
# 1. APPLICATION CONFIGURATION
# ==========================================

app = Flask(__name__, template_folder="../templates", static_folder="../static")

# Limit incoming request body size to 10 KB
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024


# ==========================================
# 2. RESPONSE SECURITY HEADERS
# ==========================================


@app.after_request
def add_security_headers(response):

    # Prevent caching of password analysis responses
    if request.path == "/api/analyze":

        response.headers["Cache-Control"] = (
            "no-store, no-cache, must-revalidate, private"
        )

        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"

    # Prevent browsers from interpreting content incorrectly
    response.headers["X-Content-Type-Options"] = "nosniff"

    return response


# ==========================================
# 3. HOME PAGE
# ==========================================


@app.route("/", methods=["GET"])
def home():

    return render_template("index.html")


# ==========================================
# 4. PASSWORD ANALYSIS API
# ==========================================


@app.route("/api/analyze", methods=["POST"])
def analyze():

    try:

        # Check JSON content type
        if not request.is_json:

            return jsonify({"error": "Content-Type must be application/json."}), 415

        # Read JSON request
        data = request.get_json(silent=True)

        if not isinstance(data, dict):

            return jsonify({"error": "Invalid JSON request."}), 400

        # Extract password
        password = data.get("password")

        # Validate password type
        if not isinstance(password, str):

            return jsonify({"error": "Password must be a string."}), 400

        # Validate empty password
        if not password:

            return jsonify({"error": "Please provide a password."}), 400

        # Validate password length
        if len(password) > 256:

            return (
                jsonify({"error": "Password exceeds the maximum allowed length."}),
                400,
            )

        # ==========================================
        # 5. PASSWORD ANALYSIS
        # ==========================================

        result = analyze_password(password)

        # ==========================================
        # 6. VALIDATE ANALYZER RESPONSE
        # ==========================================

        if not isinstance(result, dict):

            app.logger.error("Password analyzer returned an invalid result.")

            return jsonify({"error": "Password analysis failed."}), 500

        required_fields = {"score", "strength", "recommendations"}

        if not required_fields.issubset(result):

            app.logger.error("Password analyzer response is incomplete.")

            return jsonify({"error": "Password analysis failed."}), 500

        # Validate score
        score = result["score"]

        if (
            isinstance(score, bool)
            or not isinstance(score, int)
            or not 0 <= score <= 100
        ):

            app.logger.error("Password analyzer returned an invalid score.")

            return jsonify({"error": "Password analysis failed."}), 500

        # Validate strength
        if result["strength"] not in {"STRONG", "MEDIUM", "WEAK"}:

            app.logger.error("Password analyzer returned invalid strength.")

            return jsonify({"error": "Password analysis failed."}), 500

        # Validate recommendations
        if not isinstance(result["recommendations"], list) or not all(
            isinstance(item, str) for item in result["recommendations"]
        ):

            app.logger.error("Password analyzer returned invalid recommendations.")

            return jsonify({"error": "Password analysis failed."}), 500

        # ==========================================
        # 7. RETURN ANALYSIS RESULT
        # ==========================================

        return jsonify(result), 200

    # ==========================================
    # 8. HANDLE OVERSIZED REQUESTS
    # ==========================================

    except RequestEntityTooLarge:

        return jsonify({"error": "Request is too large."}), 413

    # ==========================================
    # 9. HANDLE UNEXPECTED ERRORS
    # ==========================================

    except Exception:

        # Never log passwords or exception details
        app.logger.error("An unexpected error occurred during password analysis.")

        return jsonify({"error": "An internal server error occurred."}), 500


# ==========================================
# 10. REQUEST SIZE ERROR HANDLER
# ==========================================


@app.errorhandler(413)
def request_too_large(error):

    return jsonify({"error": "Request is too large."}), 413


# ==========================================
# 11. APPLICATION STARTUP
# ==========================================

if __name__ == "__main__":

    app.run(host="127.0.0.1", port=5000, debug=False)
