# SecurePass – Password Security Analyzer

A Python Flask-based web application that evaluates password strength using security rules and provides recommendations to create stronger passwords.

## Features

- Password strength evaluation.
- Strength score from 0 to 100.
- Strong, Medium and Weak classifications.
- Checks for uppercase and lowercase letters.
- Checks for numbers and special characters.
- Detects common passwords and predictable patterns.
- Detects repeated characters.
- Real-time password checklist.
- Show/Hide password functionality.
- Automatic password field clearing after successful analysis.
- API input validation and error handling.
- Security response headers and no-cache protection.

## Technologies Used

- Python
- Flask
- HTML5
- CSS3
- JavaScript
- REST API
- Git and GitHub

## Project Structure

```text
SecurePass/
├── backend/
│   ├── analyzer.py
│   └── app.py
├── static/
│   ├── css/
│   │   └── style.css
│   └── js/
│       └── app.js
├── templates/
│   └── index.html
├── tests/
│   └── test_analyzer.py
├── .gitignore
└── README.md
```

## Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/veeresh205/SecurePass-Password-Security-Analyzer.git
```

### 2. Navigate to the project

```bash
cd SecurePass-Password-Security-Analyzer
```

### 3. Create a virtual environment

```bash
python -m venv venv
```

### 4. Activate the virtual environment

Windows PowerShell:

```powershell
.\venv\Scripts\Activate.ps1
```

### 5. Install dependencies

```bash
pip install Flask requests
```

### 6. Run the application

```bash
python -m backend.app
```

Open your browser:

```text
http://127.0.0.1:5000
```

## Run Unit Tests

```bash
python -m unittest discover -s tests -v
```

## API Endpoint

**POST** `/api/analyze`

Example JSON request:

```json
{
  "password": "DummyPassword!2026"
}
```

The API returns a password score, strength classification and recommendations.

## Security Notes

- Passwords are not intentionally stored by the application.
- API responses use no-cache headers.
- Input validation is implemented.
- Passwords are cleared from the input field after successful analysis.
- This is an educational, rule-based password analyzer, not a production-grade password security or breach-detection service.
- Use dummy passwords when testing. Never enter your real passwords.

## Future Improvements

- Password breach checking using a privacy-preserving service.
- More advanced password entropy analysis.
- Additional automated security tests.
- Deployment with a production-ready server.

## Author

**Veeresh Patil**

GitHub: https://github.com/veeresh205
