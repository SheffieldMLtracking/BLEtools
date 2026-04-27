from distutils.core import setup
setup(
  name = 'BLEtools',
  packages = ['BLEtools'],
  version = '1.0',
  description = 'Set of tools to work with the BLE monitoring tracking system.',
  author = 'Sheffield ML Group',
  author_email = 'm.t.smith@sheffield.ac.uk',
  url = 'https://github.com/SheffieldMLtracking/BLEtools.git',
  download_url = 'https://github.com/SheffieldMLtracking/BLEtools.git',
  keywords = ['bee','BLE'],
  classifiers = [],
  install_requires=['numpy'],
  #later these need adding ...
  #scripts=['bin/ble-new-session','bin/ble-web','bin/ble-check','bin/ble-calibration','bin/ble-transmitter'],
)
