````markdown
# 🕵️ Passive OSINT Aggregator

A lightweight tool for collecting passive intelligence about a target domain from multiple public sources.  
Supports integrations with GitHub Code Search and Have I Been Pwned (HIBP) APIs.

---

## ⚙️ Setup Instructions

1. **Create a virtual environment and install requirements**

```bash
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
pip install -r requirements.txt
````

---

## 🚀 Usage Examples

### Run basic aggregator

```bash
python passive_osint.py --domain example.com
```

### Run with GitHub Code Search (optional)

Set your GitHub token and run:

```bash
python passive_osint.py --domain example.com --github-token YOUR_GITHUB_TOKEN
```

### Run with Have I Been Pwned (HIBP) API (optional)

If you have an HIBP API key and want to check discovered email addresses:

```bash
python passive_osint.py --domain example.com --hibp-key YOUR_HIBP_KEY
```

---

## 📁 Output Files

After execution, the tool generates:

* `results_<target>_<timestamp>.json` — Full detailed JSON report
* `summary_<target>_<timestamp>.csv` — Quick CSV summary for scanning results

---

💡 *Tip: Combine multiple data sources for a more complete OSINT profile of your target!*

```


