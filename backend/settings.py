"""
Sentinel Firewall
Settings Manager

Dark theme is fixed.
Theme configuration has been removed.
"""

import json
import os


class SettingsManager:

    SETTINGS_FILE = "config/settings.json"


    DEFAULT_SETTINGS = {

        "auto_refresh": True,

        "refresh_interval": 2,

        "log_refresh": True,

        "max_logs": 100,

        "firewall_enabled": True

    }


    def __init__(self):

        self.settings = {}

        self.load()


    # ==================================================
    # LOAD SETTINGS
    # ==================================================

    def load(self):

        if not os.path.exists(
            self.SETTINGS_FILE
        ):

            self.settings = (
                self.DEFAULT_SETTINGS.copy()
            )

            self.save()

            return


        try:

            with open(
                self.SETTINGS_FILE,
                "r",
                encoding="utf-8"
            ) as file:

                self.settings = json.load(file)


            # Remove old theme setting
            # from previous versions.

            self.settings.pop(
                "theme",
                None
            )


            # Make sure all required settings exist.

            for key, value in self.DEFAULT_SETTINGS.items():

                if key not in self.settings:

                    self.settings[key] = value


            self.save()


        except Exception:

            self.settings = (
                self.DEFAULT_SETTINGS.copy()
            )

            self.save()


    # ==================================================
    # SAVE SETTINGS
    # ==================================================

    def save(self):

        directory =os.path.dirname(
            self.SETTINGS_FILE
        )

        if directory:

            os.makedirs(
                directory,
                exist_ok=True
            )


        with open(
            self.SETTINGS_FILE,
            "w",
            encoding="utf-8"
        ) as file:

            json.dump(
                self.settings,
                file,
                indent=4
            )


    # ==================================================
    # GET ALL SETTINGS
    # ==================================================

    def get(self):

        return self.settings


    # ==================================================
    # GET SINGLE VALUE
    # ==================================================

    def get_value(
        self,
        key,
        default=None
    ):

        return self.settings.get(
            key,
            default
        )


    # ==================================================
    # SET SINGLE VALUE
    # ==================================================

    def set_value(
        self,
        key,
        value
    ):

        # Theme is no longer supported.

        if key == "theme":

            return


        self.settings[key] = value

        self.save()


    # ==================================================
    # UPDATE MULTIPLE SETTINGS
    # ==================================================

    def update(
        self,
        new_settings
    ):

        if not isinstance(
            new_settings,
            dict
        ):

            return False


        # Remove obsolete theme
        # if an old frontend sends it.

        new_settings.pop(
            "theme",
            None
        )


        self.settings.update(
            new_settings
        )


        self.save()

        return True


    # ==================================================
    # RESET SETTINGS
    # ==================================================

    def reset(self):

        self.settings = (
            self.DEFAULT_SETTINGS.copy()
        )

        self.save()

        return self.settings


# ======================================================
# GLOBAL SETTINGS MANAGER
# ======================================================

settings_manager = SettingsManager()