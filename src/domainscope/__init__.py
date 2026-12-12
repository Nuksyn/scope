import logging

# Until the CLI sets up the log file, logged errors go nowhere (not to stderr).
logging.getLogger(__name__).addHandler(logging.NullHandler())
