#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
Setup script for PhishingDetector package.
This file allows the package to be installed via pip.
"""

from setuptools import setup, find_packages

with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

with open("requirements-prod.txt", "r", encoding="utf-8") as fh:
    install_requires = [line.strip() for line in fh if line.strip() and not line.startswith("#")]

setup(
    name="phishing-detector",
    version="1.0.0",
    author="qi18193123018-hub",
    description="Comprehensive phishing link detection tool with AI and graph analysis",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/qi18193123018-hub/PD",
    packages=find_packages(exclude=["tests", "tests.*", "docs"]),
    classifiers=[
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.11",
        "License :: OSI Approved :: MIT License",
        "Operating System :: Microsoft :: Windows",
        "Topic :: Security",
    ],
    python_requires=">=3.11",
    install_requires=install_requires,
    entry_points={
        "console_scripts": [
            "phishing-detector=main:main",
        ],
    },
    include_package_data=True,
    zip_safe=False,
)
