def register_blueprints(app):
    from . import admin, api, auth, logs, main, sources, watch
    for mod in (auth, main, watch, sources, admin, api, logs):
        app.register_blueprint(mod.bp)
