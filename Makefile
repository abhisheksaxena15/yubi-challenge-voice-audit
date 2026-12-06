IMAGE ?= yubi-voice-audit

.PHONY: run test local demo
# THE one command: builds the container and runs the whole evaluation end-to-end (~1 minute).
run:
	docker build -t $(IMAGE) .
	docker run --rm -v "$(CURDIR)/out:/app/out" $(IMAGE)

test:
	PYTHONPATH=src python3 -m unittest discover -s tests -v

local:
	PYTHONPATH=src python3 -m voiceaudit

# Live playground at http://localhost:8000 (paste a transcript, see violations instantly)
demo:
	docker build -t $(IMAGE) .
	docker run --rm -p 8000:8000 $(IMAGE) python -m voiceaudit --serve
