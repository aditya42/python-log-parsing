.PHONY: install test lint demo

install:
	pip install -e ".[dev]"

test:
	pytest --cov=sdet_log_analyzer --cov-report=term-missing

lint:
	ruff check .

demo:
	sdet-log analyze sample_logs/application.log
	sdet-log errors sample_logs/application.log
	sdet-log classify sample_logs/playwright.log
