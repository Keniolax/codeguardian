"""A local, read-only console on the model: `python -m codeguardian.v2.ui --db model.db`.

It never writes the model file. SQLite may create its -wal and -shm side files beside a
model that has none, when the directory can be written.
"""
