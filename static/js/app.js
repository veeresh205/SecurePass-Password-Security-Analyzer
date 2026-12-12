
// ==========================================
// SECUREPASS - PASSWORD SECURITY ANALYZER
// ==========================================

// HTML Elements
const passwordForm = document.getElementById("passwordForm");
const passwordInput = document.getElementById("password");
const resultDiv = document.getElementById("result");
const togglePassword = document.getElementById("togglePassword");

// Strength meter elements
const strengthText = document.getElementById("strengthText");
const strengthProgress = document.getElementById("strengthProgress");

// ==========================================
// 1. PASSWORD CHECKLIST ELEMENTS
// ==========================================

const checkLength = document.getElementById("checkLength");
const checkUppercase = document.getElementById("checkUppercase");
const checkLowercase = document.getElementById("checkLowercase");
const checkNumber = document.getElementById("checkNumber");
const checkSpecial = document.getElementById("checkSpecial");
const checkCommon = document.getElementById("checkCommon");
const checkPattern = document.getElementById("checkPattern");
const checkRepeated = document.getElementById("checkRepeated");

// ==========================================
// 2. SECURITY DETECTION RULES
// ==========================================

const commonPasswords = [
    "password",
    "admin",
    "qwerty",
    "123456",
    "password123",
    "welcome",
    "letmein",
    "admin123",
    "12345678",
    "iloveyou"
];

const predictablePatterns = [
    "123456",
    "abcdef",
    "qwerty",
    "password",
    "111111",
    "654321"
];

// ==========================================
// 3. UPDATE CHECKLIST ITEM
// ==========================================

function updateChecklist(element, isValid) {

    const icon = element.querySelector(".check-icon");

    if (isValid) {
        element.classList.add("valid");
        element.classList.remove("invalid");
        icon.textContent = "✓";
    } else {
        element.classList.remove("valid");
        element.classList.add("invalid");
        icon.textContent = "○";
    }
}

// ==========================================
// 4. RESET PASSWORD CHECKLIST
// ==========================================

function resetChecklist() {

    const checklistItems = [
        checkLength,
        checkUppercase,
        checkLowercase,
        checkNumber,
        checkSpecial,
        checkCommon,
        checkPattern,
        checkRepeated
    ];

    checklistItems.forEach(function (element) {

        element.classList.remove("valid", "invalid");

        element.querySelector(".check-icon").textContent = "○";

    });
}

// ==========================================
// 5. PASSWORD STRENGTH METER
// ==========================================

function updateStrengthMeter(score, strength) {

    strengthProgress.style.width = score + "%";

    strengthText.textContent = strength;

    strengthProgress.className = "";
    strengthText.className = "";

    strengthProgress.classList.add(strength.toLowerCase());
    strengthText.classList.add(strength.toLowerCase());
}

// ==========================================
// 6. LIVE PASSWORD VALIDATION
// ==========================================

function validatePassword(password) {

    const lowerPassword = password.toLowerCase();

    // Length validation
    updateChecklist(
        checkLength,
        password.length >= 12
    );

    // Uppercase validation
    updateChecklist(
        checkUppercase,
        /[A-Z]/.test(password)
    );

    // Lowercase validation
    updateChecklist(
        checkLowercase,
        /[a-z]/.test(password)
    );

    // Number validation
    updateChecklist(
        checkNumber,
        /[0-9]/.test(password)
    );

    // Special character validation
    updateChecklist(
        checkSpecial,
        /[^A-Za-z0-9]/.test(password)
    );

    // Common password detection
    const isCommon = commonPasswords.includes(lowerPassword);

    updateChecklist(
        checkCommon,
        !isCommon
    );

    // Predictable pattern detection
    const hasPredictablePattern = predictablePatterns.some(
        pattern => lowerPassword.includes(pattern)
    );

    updateChecklist(
        checkPattern,
        !hasPredictablePattern
    );

    // Repeated character detection
    const hasRepeatedCharacters = /(.)\1{3,}/.test(password);

    updateChecklist(
        checkRepeated,
        !hasRepeatedCharacters
    );
}

// ==========================================
// 7. LISTEN FOR PASSWORD INPUT
// ==========================================

passwordInput.addEventListener("input", function () {

    validatePassword(passwordInput.value);

    // Clear old analysis when password changes
    resultDiv.replaceChildren();

    // Reset strength meter until next analysis
    strengthProgress.style.width = "0%";
    strengthProgress.className = "";

    strengthText.textContent = "Not Tested";
    strengthText.className = "";
});

// ==========================================
// 8. SHOW / HIDE PASSWORD
// ==========================================

togglePassword.addEventListener("click", function () {

    if (passwordInput.type === "password") {

        passwordInput.type = "text";
        togglePassword.textContent = "Hide";

        togglePassword.setAttribute(
            "aria-label",
            "Hide password"
        );

        togglePassword.setAttribute(
            "aria-pressed",
            "true"
        );

    } else {

        passwordInput.type = "password";
        togglePassword.textContent = "Show";

        togglePassword.setAttribute(
            "aria-label",
            "Show password"
        );

        togglePassword.setAttribute(
            "aria-pressed",
            "false"
        );
    }
});

// ==========================================
// 9. CLEAR PASSWORD AFTER SUCCESSFUL ANALYSIS
// ==========================================

function clearPasswordInput() {

    passwordInput.value = "";

    passwordInput.type = "password";

    togglePassword.textContent = "Show";

    togglePassword.setAttribute(
        "aria-label",
        "Show password"
    );

    togglePassword.setAttribute(
        "aria-pressed",
        "false"
    );

    resetChecklist();
}

// ==========================================
// 10. PASSWORD ANALYSIS FORM
// ==========================================

passwordForm.addEventListener("submit", async function (event) {

    event.preventDefault();

    const password = passwordInput.value;

    if (!password) {

        resultDiv.textContent = "Please enter a password.";
        return;
    }

    resultDiv.textContent = "Analyzing password...";

    try {

        // Send password to Flask backend
        const response = await fetch("/api/analyze", {

            method: "POST",

            headers: {
                "Content-Type": "application/json"
            },

            body: JSON.stringify({
                password: password
            })

        });

        const data = await response.json();

        if (!response.ok) {

            throw new Error(
                data.error || "Analysis failed."
            );
        }

        // Validate backend response
        const score = Number(data.score);

        if (
            !Number.isFinite(score) ||
            score < 0 ||
            score > 100 ||
            !Array.isArray(data.recommendations)
        ) {

            throw new Error(
                "Invalid analysis response from server."
            );
        }

        // Validate password strength
        const strength = String(data.strength || "").toUpperCase();

        if (!["STRONG", "MEDIUM", "WEAK"].includes(strength)) {

            throw new Error(
                "Invalid password strength received."
            );
        }

        // ==========================================
        // 11. UPDATE STRENGTH METER
        // ==========================================

        updateStrengthMeter(score, strength);

        // Clear previous results
        resultDiv.replaceChildren();

        // ==========================================
        // 12. CIRCULAR SECURITY SCORE METER
        // ==========================================

        const scoreContainer = document.createElement("div");

        scoreContainer.className = "score-container";

        const scoreCircle = document.createElement("div");

        scoreCircle.className = "score-circle";

        scoreCircle.style.setProperty(
            "--score",
            score
        );

        const scoreValue = document.createElement("span");

        scoreValue.className = "score-value";

        scoreValue.textContent = score;

        const scoreLabel = document.createElement("span");

        scoreLabel.className = "score-label";

        scoreLabel.textContent = "OUT OF 100";

        scoreCircle.appendChild(scoreValue);
        scoreCircle.appendChild(scoreLabel);

        scoreContainer.appendChild(scoreCircle);

        resultDiv.appendChild(scoreContainer);

        // ==========================================
        // 13. PASSWORD STRENGTH INDICATOR
        // ==========================================

        const strengthHeading = document.createElement("h3");

        strengthHeading.className = "strength-heading";

        strengthHeading.classList.add(
            strength.toLowerCase()
        );

        strengthHeading.textContent =
            "Password Strength: " + strength;

        resultDiv.appendChild(strengthHeading);

        // ==========================================
        // 14. SECURITY RECOMMENDATIONS
        // ==========================================

        const heading = document.createElement("h3");

        heading.textContent = "Security Recommendations";

        resultDiv.appendChild(heading);

        if (data.recommendations.length > 0) {

            const list = document.createElement("ul");

            data.recommendations.forEach(function (recommendation) {

                const item = document.createElement("li");

                item.textContent = String(recommendation);

                list.appendChild(item);

            });

            resultDiv.appendChild(list);

        } else {

            const message = document.createElement("p");

            message.textContent =
                "No basic character-rule improvements needed.";

            resultDiv.appendChild(message);
        }

        // ==========================================
        // 15. CLEAR PASSWORD AFTER SUCCESSFUL ANALYSIS
        // ==========================================

        clearPasswordInput();

    } catch (error) {

        resultDiv.textContent =
            "Error: " + error.message;
    }
});
