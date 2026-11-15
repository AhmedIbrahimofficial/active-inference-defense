"""AISS Synthetic Incident Generator.

Generates controlled incidents with known ground-truth causes for testing
and evaluation. Each incident contains:
- Known ground-truth cause
- Buggy source
- Fixed source (where applicable)
- Test cases
- Expected failure
- Evidence records
- Causal relationships
- Expected diagnosis

Synthetic data is always clearly labelled as synthetic.
Never mixed with real-world benchmark records without provenance.
"""

from __future__ import annotations

import uuid
from typing import Any

from datasets.models import DatasetName, DatasetRecord


class SyntheticIncidentGenerator:
    """Generates synthetic engineering incidents for evaluation."""

    def generate_undefined_variable(self) -> DatasetRecord:
        """Incident: function uses an undefined variable."""
        buggy = "def calculate(x):\n    return x + undefined_var\n"
        fixed = "def calculate(x):\n    return x + 1\n"
        return DatasetRecord(
            record_id=str(uuid.uuid4())[:16],
            dataset_name=DatasetName.SYNTHETIC,
            language="python",
            repository="synthetic/test",
            bug_id="syn-undef-001",
            issue_description="Function references undefined variable 'undefined_var'",
            buggy_source=buggy,
            fixed_source=fixed,
            patch="--- a/synthetic.py\n+++ b/synthetic.py\n@@ -1,2 +1,2 @@\n def calculate(x):\n-    return x + undefined_var\n+    return x + 1\n",
            failing_tests=["tests/test_calculate.py::test_calculate"],
            passing_tests=["tests/test_calculate.py::test_valid_input"],
            execution_logs=(
                "FAILED tests/test_calculate.py::test_calculate - "
                "NameError: name 'undefined_var' is not defined\n"
                "Traceback (most recent call last):\n"
                '  File "tests/test_calculate.py", line 5, in test_calculate\n'
                "    result = calculate(2)\n"
                '  File "synthetic.py", line 2, in calculate\n'
                "    return x + undefined_var\n"
                "NameError: name 'undefined_var' is not defined"
            ),
            source_locations=["synthetic.py"],
            labels={"error_type": "NameError", "category": "undefined_variable"},
            license="synthetic",
            provenance="synthetic_incident_generator",
            is_synthetic=True,
            expected_root_cause="NameError: name 'undefined_var' is not defined (in synthetic.py)",
            expected_diagnosis="NameError caused by referencing undefined variable in calculate()",
        )

    def generate_wrong_arguments(self) -> DatasetRecord:
        """Incident: caller passes wrong number of arguments."""
        buggy = (
            "def add(a, b):\n    return a + b\n\n"
            "def main():\n    return add(1, 2, 3)\n"
        )
        fixed = (
            "def add(a, b):\n    return a + b\n\n"
            "def main():\n    return add(1, 2)\n"
        )
        return DatasetRecord(
            record_id=str(uuid.uuid4())[:16],
            dataset_name=DatasetName.SYNTHETIC,
            language="python",
            repository="synthetic/test",
            bug_id="syn-args-001",
            issue_description="Function called with wrong number of arguments",
            buggy_source=buggy,
            fixed_source=fixed,
            patch="--- a/synthetic.py\n+++ b/synthetic.py\n@@ -3,3 +3,3 @@\n def main():\n-    return add(1, 2, 3)\n+    return add(1, 2)\n",
            failing_tests=["tests/test_main.py::test_main"],
            execution_logs=(
                "FAILED tests/test_main.py::test_main - "
                "TypeError: add() takes 2 positional arguments but 3 were given\n"
                "Traceback (most recent call last):\n"
                '  File "tests/test_main.py", line 4, in test_main\n'
                "    result = main()\n"
                '  File "synthetic.py", line 5, in main\n'
                "    return add(1, 2, 3)\n"
                "TypeError: add() takes 2 positional arguments but 3 were given"
            ),
            source_locations=["synthetic.py"],
            labels={"error_type": "TypeError", "category": "wrong_arguments"},
            license="synthetic",
            provenance="synthetic_incident_generator",
            is_synthetic=True,
            expected_root_cause="TypeError: add() takes 2 positional arguments but 3 were given (in synthetic.py)",
            expected_diagnosis="TypeError caused by wrong argument count in call to add()",
        )

    def generate_broken_import(self) -> DatasetRecord:
        """Incident: import statement references non-existent module."""
        buggy = "import nonexistent_module\n\ndef handler():\n    return nonexistent_module.process()\n"
        fixed = "import json\n\ndef handler():\n    return json.dumps({})\n"
        return DatasetRecord(
            record_id=str(uuid.uuid4())[:16],
            dataset_name=DatasetName.SYNTHETIC,
            language="python",
            repository="synthetic/test",
            bug_id="syn-import-001",
            issue_description="Import of non-existent module",
            buggy_source=buggy,
            fixed_source=fixed,
            patch="--- a/synthetic.py\n+++ b/synthetic.py\n@@ -1,3 +1,3 @@\n-import nonexistent_module\n+import json\n\n def handler():\n-    return nonexistent_module.process()\n+    return json.dumps({})\n",
            failing_tests=["tests/test_handler.py::test_handler"],
            execution_logs=(
                "FAILED tests/test_handler.py::test_handler - "
                "ModuleNotFoundError: No module named 'nonexistent_module'\n"
                "Traceback (most recent call last):\n"
                '  File "tests/test_handler.py", line 1, in <module>\n'
                "    from synthetic import handler\n"
                '  File "synthetic.py", line 1, in <module>\n'
                "    import nonexistent_module\n"
                "ModuleNotFoundError: No module named 'nonexistent_module'"
            ),
            source_locations=["synthetic.py"],
            labels={"error_type": "ModuleNotFoundError", "category": "broken_import"},
            license="synthetic",
            provenance="synthetic_incident_generator",
            is_synthetic=True,
            expected_root_cause="ModuleNotFoundError: No module named 'nonexistent_module' (in synthetic.py)",
            expected_diagnosis="ModuleNotFoundError caused by importing non-existent module",
        )

    def generate_configuration_error(self) -> DatasetRecord:
        """Incident: missing configuration value causes failure."""
        buggy = (
            "import os\n\n"
            "def get_timeout():\n"
            "    return int(os.environ['TIMEOUT'])\n"
        )
        fixed = (
            "import os\n\n"
            "def get_timeout():\n"
            "    return int(os.environ.get('TIMEOUT', '30'))\n"
        )
        return DatasetRecord(
            record_id=str(uuid.uuid4())[:16],
            dataset_name=DatasetName.SYNTHETIC,
            language="python",
            repository="synthetic/test",
            bug_id="syn-config-001",
            issue_description="Missing configuration causes KeyError",
            buggy_source=buggy,
            fixed_source=fixed,
            patch="--- a/synthetic.py\n+++ b/synthetic.py\n@@ -4,2 +4,2 @@\n     return int(os.environ['TIMEOUT'])\n-    return int(os.environ['TIMEOUT'])\n+    return int(os.environ.get('TIMEOUT', '30'))\n",
            failing_tests=["tests/test_config.py::test_get_timeout"],
            execution_logs=(
                "FAILED tests/test_config.py::test_get_timeout - KeyError: 'TIMEOUT'\n"
                "Traceback (most recent call last):\n"
                '  File "tests/test_config.py", line 3, in test_get_timeout\n'
                "    timeout = get_timeout()\n"
                '  File "synthetic.py", line 4, in get_timeout\n'
                "    return int(os.environ['TIMEOUT'])\n"
                "KeyError: 'TIMEOUT'"
            ),
            source_locations=["synthetic.py"],
            labels={"error_type": "KeyError", "category": "configuration_error"},
            license="synthetic",
            provenance="synthetic_incident_generator",
            is_synthetic=True,
            expected_root_cause="KeyError: 'TIMEOUT' (in synthetic.py)",
            expected_diagnosis="KeyError caused by missing environment variable TIMEOUT",
        )

    def generate_data_flow_problem(self) -> DatasetRecord:
        """Incident: data flows from source to sink without sanitization."""
        buggy = (
            "def query_db(user_input):\n"
            "    sql = f\"SELECT * FROM users WHERE name = '{user_input}'\"\n"
            "    return execute(sql)\n"
        )
        fixed = (
            "def query_db(user_input):\n"
            "    sql = \"SELECT * FROM users WHERE name = ?\"\n"
            "    return execute(sql, (user_input,))\n"
        )
        return DatasetRecord(
            record_id=str(uuid.uuid4())[:16],
            dataset_name=DatasetName.SYNTHETIC,
            language="python",
            repository="synthetic/test",
            bug_id="syn-taint-001",
            issue_description="User input flows directly into SQL query without parameterization",
            buggy_source=buggy,
            fixed_source=fixed,
            patch="--- a/synthetic.py\n+++ b/synthetic.py",
            failing_tests=["tests/test_security.py::test_sql_injection"],
            passing_tests=["tests/test_security.py::test_safe_query"],
            execution_logs=(
                "FAILED tests/test_security.py::test_sql_injection - "
                "AssertionError: Expected parameterized query\n"
                "Traceback (most recent call last):\n"
                '  File "tests/test_security.py", line 8, in test_sql_injection\n'
                "    assert is_parameterized(query_db(\"test\"))\n"
                '  File "synthetic.py", line 2, in query_db\n'
                "    sql = f\"SELECT * FROM users WHERE name = '{user_input}'\"\n"
                "AssertionError: Expected parameterized query, got f-string interpolation"
            ),
            source_locations=["synthetic.py"],
            labels={"error_type": "AssertionError", "category": "data_flow", "taint": True},
            license="synthetic",
            provenance="synthetic_incident_generator",
            is_synthetic=True,
            expected_root_cause="AssertionError: Expected parameterized query (in synthetic.py)",
            expected_diagnosis="Data flow from user input to SQL execution without parameterization",
        )

    def generate_multiple_plausible_causes(self) -> DatasetRecord:
        """Incident: multiple plausible root causes exist.

        Tests whether the engine can compare competing hypotheses.
        """
        buggy = (
            "def process(data, config):\n"
            "    result = transform(data, config)\n"
            "    return result['value']\n"
        )
        return DatasetRecord(
            record_id=str(uuid.uuid4())[:16],
            dataset_name=DatasetName.SYNTHETIC,
            language="python",
            repository="synthetic/test",
            bug_id="syn-ambiguous-001",
            issue_description="Multiple plausible root causes — transform returns wrong structure, config is wrong, or data is malformed",
            buggy_source=buggy,
            failing_tests=["tests/test_process.py::test_process"],
            passing_tests=["tests/test_process.py::test_process_valid"],
            execution_logs=(
                "FAILED tests/test_process.py::test_process - "
                "KeyError: 'value'\n"
                "Traceback (most recent call last):\n"
                '  File "tests/test_process.py", line 5, in test_process\n'
                "    assert process({'x': 1}, {}) == 42\n"
                '  File "synthetic.py", line 3, in process\n'
                "    return result['value']\n"
                "KeyError: 'value'"
            ),
            source_locations=["synthetic.py"],
            labels={
                "error_type": "KeyError",
                "category": "ambiguous_cause",
                "competing_hypotheses": [
                    "transform() returns wrong structure",
                    "config parameter is incorrect",
                    "data is malformed",
                ],
            },
            license="synthetic",
            provenance="synthetic_incident_generator",
            is_synthetic=True,
            expected_root_cause="KeyError: 'value' (in synthetic.py)",
            expected_diagnosis="Multiple hypotheses — engine should suggest distinguishing test",
        )

    def generate_all(self) -> list[DatasetRecord]:
        """Generate all synthetic incidents."""
        return [
            self.generate_undefined_variable(),
            self.generate_wrong_arguments(),
            self.generate_broken_import(),
            self.generate_configuration_error(),
            self.generate_data_flow_problem(),
            self.generate_multiple_plausible_causes(),
        ]
