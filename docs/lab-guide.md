# Lab guide

1. Run the low sample: `python3 ransomware_leak_exposure_analyzer.py examples/sample-low.json`
2. Run the critical sample and identify the single asset that gives an
   extortionist the most leverage, and why.
3. Fix the exposed sample top-down (DLP, retention, ownership) and watch
   the worst-asset weighting move the score.
4. Build an inventory of your five most publishable data stores and gate
   it in CI with `--fail-below 75`.

Discussion: if this data were published tomorrow, which asset would hurt
most, and what would you delete today to reduce that?
