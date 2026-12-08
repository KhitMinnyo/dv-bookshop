from pathlib import Path

import pytest


@pytest.fixture
def isolated_app(tmp_path, monkeypatch):
    """Import the Flask app with all mutable state redirected to tmp_path."""
    import app as bookshop

    monkeypatch.setattr(bookshop, 'USER_DB', str(tmp_path / 'users.db'))
    monkeypatch.setattr(bookshop, 'SHOP_DB', str(tmp_path / 'bookshop.db'))
    monkeypatch.setattr(bookshop, 'RACE_DB', str(tmp_path / 'race_lab.db'))
    monkeypatch.setattr(bookshop, 'LAB_CONFIG_FILE', str(tmp_path / 'lab_config.json'))
    monkeypatch.setattr(bookshop, 'UPLOAD_FOLDER', str(tmp_path / 'uploads'))
    Path(bookshop.UPLOAD_FOLDER).mkdir()
    monkeypatch.setattr(bookshop, 'LOGIN_ATTEMPTS', {})
    bookshop.init_user_db()
    bookshop.init_shop_db()
    bookshop.init_race_lab_db(reset=True)
    monkeypatch.setitem(bookshop.app.config, 'LEARNING_DB', str(tmp_path / 'learning.db'))
    bookshop.app.config.update(TESTING=True)
    yield bookshop
    bookshop.app.config.update(TESTING=False)
