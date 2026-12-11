"""Statistical helpers: fractional logit with average marginal contrasts, Firth logistic, Holm, AUC."""
import numpy as np
import pandas as pd
import patsy
import statsmodels.api as sm
from scipy import stats

COVARIATES = "C(state_fe) + C(email_platform) + C(hosting_type) + log_domain_age + age_missing"


def prep_covariates(df, min_state_n=30):
    df = df.copy()
    region = {s: r for r, ss in {
        "NE": "CT ME MA NH RI VT NJ NY PA", "MW": "IL IN MI OH WI IA KS MN MO NE ND SD",
        "S": "DE DC FL GA MD NC SC VA WV AL KY MS TN AR LA OK TX",
        "W": "AZ CO ID MT NV NM UT WY AK CA HI OR WA"}.items() for s in ss.split()}
    counts = df["state"].value_counts()
    df["state_fe"] = np.where(df["state"].map(counts).fillna(0) >= min_state_n, df["state"],
                              "R_" + df["state"].map(region).fillna("other"))
    df["email_platform"] = df["email_platform"].fillna("none")
    df["hosting_type"] = df["hosting_type"].fillna("unknown")
    df["age_missing"] = df["log_domain_age"].isna().astype(int)
    df["log_domain_age"] = df["log_domain_age"].fillna(df["log_domain_age"].median() if df["log_domain_age"].notna().any() else 0)
    return df


class _Design:
    """patsy design info plus the columns kept after dropping constant or collinear columns."""

    def __init__(self, info, keep):
        self.info, self.keep = info, keep

    def matrix(self, df):
        X = patsy.build_design_matrices([self.info], df, return_type="dataframe")[0]
        return X[self.keep]


def _independent_columns(X):
    keep = [c for c in X.columns if c == "Intercept" or X[c].std() > 0]
    out = []
    for c in keep:
        trial = out + [c]
        if np.linalg.matrix_rank(X[trial].values) == len(trial):
            out = trial
    return out


def frac_logit(formula, df):
    y, X = patsy.dmatrices(formula, df, return_type="dataframe")
    info = X.design_info
    keep = _independent_columns(X)
    X = X[keep]
    model = sm.GLM(y, X, family=sm.families.Binomial())
    try:
        res = model.fit(cov_type="HC3")
    except Exception:
        res = model.fit(cov_type="HC0")
    return res, _Design(info, keep)


def ame_contrast(res, design_info, df, var, a, b):
    """Average predicted PWI with `var` set to a minus set to b, over the rows of df; delta-method SE."""
    def mean_pred(params, level):
        d = df.copy()
        d[var] = level
        X = design_info.matrix(d)
        return float(np.mean(1 / (1 + np.exp(-(X.values @ params)))))
    p = res.params.values
    est = mean_pred(p, a) - mean_pred(p, b)
    eps = 1e-6
    g = np.zeros_like(p)
    for i in range(len(p)):
        pp = p.copy()
        pp[i] += eps
        g[i] = ((mean_pred(pp, a) - mean_pred(pp, b)) - est) / eps
    V = res.cov_params().values
    se = float(np.sqrt(g @ V @ g))
    return est, se


def firth_logit(y, X, maxiter=100, tol=1e-8):
    """Firth-penalized logistic regression (Jeffreys prior); returns params, se."""
    y, X = np.asarray(y, float), np.asarray(X, float)
    beta = np.zeros(X.shape[1])
    for _ in range(maxiter):
        p = 1 / (1 + np.exp(-X @ beta))
        W = p * (1 - p)
        XtWX = X.T @ (X * W[:, None])
        inv = np.linalg.inv(XtWX)
        h = np.einsum("ij,jk,ik->i", X * np.sqrt(W)[:, None], inv, X * np.sqrt(W)[:, None])
        U = X.T @ (y - p + h * (0.5 - p))
        step = inv @ U
        beta += step
        if np.max(np.abs(step)) < tol:
            break
    p = 1 / (1 + np.exp(-X @ beta))
    inv = np.linalg.inv(X.T @ (X * (p * (1 - p))[:, None]))
    return beta, np.sqrt(np.diag(inv))


def holm(pvals):
    p = pd.Series(pvals, dtype=float)
    order = p.sort_values().index
    m = len(p)
    adj, running = {}, 0.0
    for i, k in enumerate(order):
        running = max(running, min(1.0, (m - i) * p[k]))
        adj[k] = running
    return pd.Series(adj)[p.index]


def auc(score, label):
    s, l = np.asarray(score, float), np.asarray(label, int)
    r = stats.rankdata(s)
    n1, n0 = l.sum(), (1 - l).sum()
    return (r[l == 1].sum() - n1 * (n1 + 1) / 2) / (n1 * n0) if n1 and n0 else float("nan")


def one_sided_p(z, upper=True):
    return float(1 - stats.norm.cdf(z)) if upper else float(stats.norm.cdf(z))


def pooled_sd(a, b):
    a, b = np.asarray(a, float), np.asarray(b, float)
    return float(np.sqrt(((len(a) - 1) * a.var(ddof=1) + (len(b) - 1) * b.var(ddof=1)) / (len(a) + len(b) - 2)))


def wilson(k, n, z=1.96):
    if n == 0:
        return (float("nan"),) * 3
    p = k / n
    den = 1 + z ** 2 / n
    c = (p + z ** 2 / (2 * n)) / den
    h = z * np.sqrt(p * (1 - p) / n + z ** 2 / (4 * n ** 2)) / den
    return p, c - h, c + h
