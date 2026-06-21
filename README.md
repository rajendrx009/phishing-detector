# URLscan — Phishing URL Detector

A complete, runnable web app that takes a URL and predicts whether it looks
**Legitimate** or **Phishing/Suspicious**, using a RandomForest model trained
on lexical (text-based) URL features. No page is ever fetched or rendered —
everything is inferred from the URL string itself, which makes it fast and safe.

```
phishing-detector/
├── app.py                  # Flask server (routes: / and /predict)
├── feature_extraction.py   # Turns a URL string into ~25 numeric features
├── generate_dataset.py     # Builds the synthetic training dataset
├── train_model.py          # Trains & saves the RandomForest model
├── requirements.txt
├── data/
│   └── legit_or_phishing.csv
├── model/
│   └── phishing_model.pkl  # Trained model (created by train_model.py)
├── templates/
│   └── index.html
└── static/
    ├── style.css
    └── app.js
```

## 1. Setup

```bash
cd phishing-detector
python3 -m pip install -r requirements.txt
```

## 2. Build the dataset & train the model

```bash
python3 generate_dataset.py   # writes data/legit_or_phishing.csv
python3 train_model.py        # writes model/phishing_model.pkl + prints accuracy report
```

## 3. Run the web app

```bash
python3 app.py
```

Open **http://127.0.0.1:5000** in your browser, paste a URL, and click **Run scan**.

---

## About the dataset (important)

`generate_dataset.py` creates a **synthetic** dataset (3,000 URLs) by generating
realistic legitimate URLs (real popular domains + common paths) and realistic
phishing-style URLs (typosquats, IP-address hosts, suspicious subdomains,
URL shorteners, brand-impersonation keywords). This is what lets the whole
project run offline with no downloads.

It's good for learning the pipeline end-to-end, but a model trained only on
synthetic data will not generalize as well as one trained on real-world
phishing samples. **For a stronger model (recommended before treating this as
a portfolio/resume project), swap in a real public dataset:**

| Dataset | Link |
|---|---|
| UCI Phishing Websites Dataset | https://archive.ics.uci.edu/dataset/327/phishing+websites |
| Kaggle — Malicious URLs Dataset | https://www.kaggle.com/datasets/sid321axn/malicious-urls-dataset |
| Kaggle — Phishing Site URLs | https://www.kaggle.com/datasets/taruntiwarihp/phishing-site-urls |
| Mendeley Phishing URL Dataset | https://data.mendeley.com/datasets/72ptz43s9v/1 |
| PhishTank (live verified feed, needs free API key) | https://phishtank.org/developer_info.php |
| OpenPhish (community feed) | https://openphish.com/ |

To use a real dataset:
1. Download the CSV and put it in `data/`.
2. If it gives you raw URLs + label, run them through `feature_extraction.extract_features()`
   to build the same feature columns this project uses (or write a small script,
   modeled on `generate_dataset.py`, to do that conversion).
3. If it already gives you precomputed features (like the UCI dataset does),
   just rename/remap its columns to match `FEATURE_NAMES` in `feature_extraction.py`,
   or update `FEATURE_NAMES`/`train_model.py` to match its columns instead.
4. Re-run `python3 train_model.py`.

## How the model decides

`train_model.py` prints a feature-importance ranking after training — useful
for understanding which signals (URL length, HTTPS usage, digit ratio, hyphens,
suspicious keywords, etc.) are driving predictions, and for your project report
or viva if this is for coursework.

## Limitations (worth stating in any writeup)

- Lexical-only model: it can't see page content, so a phishing page hosted on
  a clean-looking domain (e.g. a compromised legitimate site) may be missed.
- Synthetic training data means the decision boundary is cleaner than real
  phishing traffic — expect lower accuracy on a real-world test set.
- Not a replacement for browser/OS-level phishing protection — frame it as a
  learning project / first line of defense, not a production security tool.
