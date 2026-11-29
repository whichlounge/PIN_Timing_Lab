# Example PythonAnywhere WSGI configuration file.
#
# This is NOT run as part of the project -- PythonAnywhere generates its own
# copy of a file like this per web app (under the Web tab -> "WSGI
# configuration file", something like
# /var/www/<you>_pythonanywhere_com_wsgi.py) and expects you to edit that
# one, not this one. Copy the two lines below into it, with the path fixed
# up to wherever you uploaded/cloned this project.
#
# See the "Deploying to PythonAnywhere" section of the README for the full
# walkthrough (uploading the project, setting the source/working directory,
# reloading the app).

import sys

project_app_dir = "/home/YOUR_USERNAME/PIN_Timing_Lab/app"
if project_app_dir not in sys.path:
    sys.path.insert(0, project_app_dir)

from wsgi_app import application  # noqa: E402  (import must follow sys.path fix-up)
