def register_blueprints(app):
    from . import admin, api, auth, main, sources, watch
    for mod in (auth, main, watch, sources, admin, api):
        app.register_blueprint(mod.bp)
