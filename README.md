# 🛡️ VulnScanPy: Web Application Vulnerability Scanner

VulnScanPy is a powerful, Python-based tool designed to automatically scan web applications for common, critical security flaws, including those listed in the **OWASP Top 10**. It provides an intuitive interface (available in both Flask web UI and Tkinter desktop GUI) for managing scans and generating detailed reports.

---

## 🎯 Objective

The primary goal of this project is to build a practical and educational tool that automates the detection of key web application vulnerabilities such as:
* **Cross-Site Scripting (XSS)**
* **SQL Injection (SQLi)**
* **Cross-Site Request Forgery (CSRF)**
* **Broken Authentication/Session Management**

---

## ✨ Features

* **Automated Discovery:** Uses `requests` and `BeautifulSoup` to crawl target URLs and identify input fields, forms, and links.
* **Payload Injection:** Implements a set of predefined, non-destructive payloads for testing common vulnerabilities (XSS, SQLi, etc.).
* **Response Analysis:** Employs **regular expressions** and pattern matching to analyze server responses and detect signs of successful injection or error-based vulnerability.
* **Dual Interface:** Provides a user-friendly interface via both a **Flask Web Application** and a **Tkinter Desktop Application**.
* **Detailed Reporting:** Logs each potential vulnerability, including the vulnerable parameter, the payload used, the evidence, and an assigned severity (Low, Medium, High).

---

## 🛠️ Technology Stack

| Category | Tool/Library | Purpose |
| :--- | :--- | :--- |
| **Core Language** | Python 3.x | Main development language. |
| **Web Requests** | `requests` | Handling HTTP requests to the target web app. |
| **Parsing** | `BeautifulSoup` | HTML/Web Page parsing and link/form discovery. |
| **Web UI** | `Flask` | Lightweight web framework for the management interface. |
| **Desktop GUI** | `tkinter` | Standard Python library for creating the desktop GUI. |
| **Vulnerability Data** | **OWASP Top 10** | Guide for defining test cases and severity. |

---

## 🚀 Getting Started

## Prerequisites

### You need **Python 3.x** installed.

```bash
# Clone the repository
git clone [https://github.com/YourUsername/VulnScanPy.git](https://github.com/YourUsername/VulnScanPy.git)
cd VulnScanPy

# Install required Python libraries
pip install requests beautifulsoup4 Flask
```

### Usage (Web UI)
```bash
# Run the Flask application
python flask_ui.py
```
Open your browser and navigate to http://127.0.0.1:5000 to start a scan.

### Usage (Desktop GUI)
```bash
# Run the Tkinter application
python tkinter_gui.py
```
###A desktop window will open where you can input the target URL and initiate the scan.

---

## 📁 Project Structure
```
VulnScanPy/
├── core_scanner.py         # Core scanning logic (shared by both UIs)
├── flask_ui.py             # Flask Web Interface implementation
├── tkinter_gui.py          # Tkinter Desktop GUI implementation
├── payloads/
│   ├── xss.txt             # XSS test strings
│   ├── sqli.txt            # SQLi test strings
│   └── general_tests.txt   # Other vulnerability test strings
├── templates/
│   ├── index.html          # Flask main UI page
│   └── results.html        # Flask scan report page
├── README.md               # This file
└── requirements.txt
```

---

## 🧠 Core Logic (core_scanner.py Overview)
1. Form Discovery: Find all <form> tags and <input> fields on the target page. 
2. Test Execution: For each input field/parameter:
    - Load a list of payloads (e.g., from payloads/sqli.txt).
    - Craft a new request, injecting the payload into the parameter.
    - Send the request and capture the response.
3. Vulnerability Analysis:
    - SQLi: Check the response for database-related error messages ("syntax error", "mysql_fetch_array", etc.).
    - XSS: Check if the injected payload (e.g., <script>alert(1)</script>) is reflected in the response body.
4.Reporting: Save the findings to a structured list or database.

---

## 🛑 Disclaimer
This tool is intended solely for educational purposes and for testing environments where explicit permission to scan has been granted. Do not use this tool on any website or network you do not own or have prior authorization to test. The developers are not responsible for any misuse or damage caused by this program.

---

## ⚙️ Technical Details
The core scanning logic (core_scanner.py) operates by performing the following request types:
* GET Parameter Testing: Appends payloads to URL query strings.
- POST Form Testing: Submits payloads within form data detected by BeautifulSoup.
+ Response Timing/Differential Analysis: Future feature planned to enhance detection of Blind SQLi.
The tool currently focuses on Black-Box Testing, analyzing the application from an external perspective without access to the source code.

---

## ⚠️ Security and Ethical Disclaimer
This tool is intended solely for educational purposes and for testing environments where explicit permission to scan has been granted. Do not use this tool on any website or network you do not own or have prior authorization to test. The developers are not responsible for any misuse or damage caused by this program. Use responsibly and ethically.

---

## 🤝 Contribution & Future Roadmap
We welcome contributions from the community! Feel free to submit issues and pull requests to improve the scanner.
Future Enhancements:
- Adding support for Header Injection testing.
- Implementing a database (e.g., SQLite) for persistent reporting and scan history.
- Developing an active session management feature for scanning authenticated areas.
- Expanding the payload library for more sophisticated checks, including SSRF and LFI/RFI.

---

## 📄 License
This project is licensed under the MIT License - see the LICENSE file for details.
