"""AISS Dataset Pipeline — acquisition, extraction, normalization, evaluation.

Directory structure:
    datasets/
        __init__.py
        models.py           — DatasetRecord, DatasetQualityReport, ManifestEntry
        manifest.py         — manifest management (which datasets to acquire)
        extractor.py        — base extraction framework
        quality.py          — quality evaluation
        bugsinpy.py         — BugsInPy extraction
        bugsjs.py           — BugsJS extraction
        codesearchnet.py    — CodeSearchNet extraction
        synthetic.py        — Synthetic Incident Generator
        reports/            — generated quality reports
"""
