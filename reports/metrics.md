Dataset: real URLs (pdd + esd), split by domain

| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | FPR |
|---|---|---|---|---|---|---|
| LogisticRegression (features) | 0.8535 | 0.747 | 0.7822 | 0.7642 | 0.9138 | 0.1155 |
| GradientBoosting (features) | 0.8856 | 0.8952 | 0.7059 | 0.7893 | 0.9346 | 0.036 |
| RandomForest (features) | 0.8817 | 0.8011 | 0.8118 | 0.8064 | 0.9393 | 0.0879 |
| LogReg (char n-grams) | 0.9422 | 0.9017 | 0.9088 | 0.9052 | 0.9825 | 0.0432 |
| Hybrid fusion (PhishGuard) | 0.9472 | 0.9039 | 0.9245 | 0.9141 | 0.9839 | 0.0429 |
