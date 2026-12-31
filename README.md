# PhishGuard

**DON'T TRUST. VERIFY FIRST.**

PhishGuard is a research prototype that classifies a submitted URL as
**PHISHING** or **LEGITIMATE** using URL-derived structural features. It
provides a Streamlit dashboard, a Random Forest classifier, and
SHAP-based explanations to help users inspect which extracted features
influenced a model output.

> **Research prototype --- not a production security product.** A
> prediction is not proof that a website is safe or malicious. Do not
> use PhishGuard as the only basis for security decisions.

## Features

-   URL input and structural feature extraction
-   Random Forest binary classification
-   Phishing and legitimate class scores
-   SHAP-based feature contribution view
-   Extracted URL feature matrix
-   Session-based scan history
-   Dark, responsive Streamlit interface

## How it works

1.  The user submits a URL.
2.  PhishGuard normalizes and validates the URL.
3.  The feature extractor derives 17 structural URL features.
4.  The saved Random Forest model predicts a class and returns class
    scores.
5.  SHAP is used to explain feature contributions for the submitted URL.
6.  The dashboard displays the prediction, explanation, extracted
    features, and session history.

PhishGuard performs **URL-structure analysis only**. It does not visit
the submitted website, inspect webpage HTML or JavaScript, query live
threat-intelligence feeds, verify domain ownership, or validate TLS
certificates.

## Technology

-   Python 3.12
-   Streamlit
-   scikit-learn --- Random Forest
-   pandas / NumPy
-   SHAP --- model explanation
-   tldextract --- domain-related feature extraction
-   joblib --- saved model loading

## Project structure

``` text
PhishGuard/
├── data/
│   ├── raw/
│   └── external/
├── models/
│   └── phishing_model_no_https.pkl
├── src/
│   ├── __init__.py
│   ├── feature_extraction.py
│   ├── train_model.py
│   ├── predict.py
│   └── explain.py
├── app.py
├── requirements.txt
├── README.md
└── .gitignore
```

The datasets are not included in this documentation package. The app
requires the trained model at `models/phishing_model_no_https.pkl`.

## Setup

The commands below assume macOS/Linux and Python 3.12.

``` bash
git clone <YOUR_REPOSITORY_URL>
cd PhishGuard

python3.12 -m venv venv
source venv/bin/activate

python -m pip install --upgrade pip
python -m pip install -r requirements.txt

# Note for macOS Intel users:
# Streamlit may attempt to build PyArrow from source.
# If installation fails because of PyArrow, do not force-install it.
# PhishGuard currently uses HTML tables instead of st.dataframe().
# The app can run without PyArrow in the tested environment.
```

Make sure the trained model exists:

``` text
models/phishing_model_no_https.pkl
```

Then launch the dashboard:

``` bash
streamlit run app.py
```

Streamlit will print a local URL, usually `http://localhost:8501`.

## Model and Evaluation

The current application uses an experimental Random Forest model trained
without the HTTPS feature. It uses 17 URL-derived structural features
and a classification threshold of 0.99.

### External evaluation results

| Metric | Original 18-feature | No HTTPS 17-feature |
|---|---:|---:|
| ROC-AUC | 0.6060 | 0.7777 |
| Accuracy | 34.14% | 62.87% |
| Precision | 17.09% | 27.02% |
| Recall | 92.81% | 92.86% |
| False Positive Rate | 75.73% | 42.17% |

Results shown above use threshold 0.99. The external dataset was used
during model comparison and threshold selection, so these results are
exploratory and are not an unbiased final benchmark.

The high false positive rate demonstrates substantial generalization
limitations. Independent external validation is required before making
real-world security effectiveness claims.

Displayed scores are uncalibrated model scores, not calibrated
probabilities of real-world harm. SHAP explains model feature
contributions; it does not prove that a URL is safe or malicious.

## Security and limitations

-   Do not enter private, authenticated, or sensitive URLs.
-   Do not open suspicious URLs just to test them.
-   Model files serialized with pickle/joblib can execute code when
    loaded. Only use model files from a trusted source.
-   PhishGuard does not provide browser isolation, sandboxing, live
    reputation checks, or a guarantee of protection.
-   A legitimate prediction does not guarantee that a site is safe; a
    phishing prediction may be a false positive.

## Reproducibility

Use the dependency versions in `requirements.txt` and Python 3.12. The
model was serialized with scikit-learn 1.5.2; using a different
scikit-learn version may cause compatibility problems when loading the
pickle file.

After installing dependencies, check syntax with:

``` bash
python -m py_compile app.py src/*.py
```

## Research integrity

PhishGuard is intended for educational and research demonstration. Any
performance claim should include the dataset, split strategy, class
mapping, threshold, and evaluation metrics. External validation is
essential before making deployment or security-effectiveness claims.

## License

Add a license before distributing or accepting contributions. If no
license file is present, all rights remain reserved by the copyright
holder.
