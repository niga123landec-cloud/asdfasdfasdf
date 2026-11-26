import os

bind='0.0.0.0:'+os.environ.get('PORT','8080')
workers=1
worker_class='gthread'
threads=8
timeout=120
graceful_timeout=30
keepalive=5
umask=0o077
accesslog=None
errorlog='-'
capture_output=True
limit_request_line=4094
limit_request_fields=40
limit_request_field_size=8190
