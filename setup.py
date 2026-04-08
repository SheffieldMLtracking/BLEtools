from distutils.core import setup
setup(
  name = 'btinference',
  packages = ['btinference'],
  version = '1.0',
  description = 'This computes the 3d path of the bee.',
  author = 'Sheffield ML Group',
  author_email = 'm.t.smith@sheffield.ac.uk',
  url = 'https://github.com/SheffieldMLtracking/BLEtools.git',
  download_url = 'https://github.com/SheffieldMLtracking/BLEtools.git',
  keywords = ['bee','BLE'],
  classifiers = [],
  install_requires=['numpy'],
  scripts=['bin/ble-web','bin/ble-check','bin/ble-read-calibration','bin/ble-read','bin/ble-transmitter','bin/ble-run-calibration'],
)
