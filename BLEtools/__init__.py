import numpy as np
import time
import os
import subprocess
import json
import serial
import pynmea2
import sys
sys.stdout.reconfigure(line_buffering=True)

def check_nrf52dk_connection():
    interface = "/dev/ttyACM0-4.4 (nRF Sniffer for Bluetooth LE)"
    output = subprocess.check_output(['tshark', '-D'], stderr=subprocess.DEVNULL, text=True)
    if interface not in output:
      print("nRF sniffer not found, try re-plugging it in...")
      sys.exit(1)
    else:
      return

def clear_nrf52dk_buffer():
    try:
      os.remove('temp.pcap')
    except:
      pass
    
    try:
      subprocess.check_output('timeout 6 /usr/bin/xvfb-run /usr/bin/wireshark -i 11 -k -w temp.pcap',shell=True)
    except:
      pass
   
def read_tag():
    x = 0
    print("Looking for tag...")
    tagFoundFlag = False
    while(tagFoundFlag == False):
      try:
        os.remove('temp.pcap')
      except:
        pass      

      try:
        subprocess.check_output('timeout 6 /usr/bin/xvfb-run /usr/bin/wireshark -i 11 -k -w temp.pcap',shell=True)
      except:
        pass

      jsonstring = subprocess.check_output('/usr/bin/tshark -r temp.pcap -T json',shell=True)
      data = json.loads(jsonstring)

      for d in data:
        l = d['_source']['layers']
        if 'btle.advertising_address' not in l['btle']: continue
        if l['btle']['btle.advertising_address'] == '80:ea:ca:70:00:04':
          x += 1
          if x > 3:
            print("Tag found!")
            tagFoundFlag = True
            break
      if x <= 3:
        print("No tag found, trying again...")
      x = 0

    try:
      os.remove('temp.pcap')
    except:
      pass

    try:
      subprocess.check_output('timeout 60 /usr/bin/xvfb-run /usr/bin/wireshark -i 11 -k -w temp.pcap',shell=True)
    except:
      pass

    jsonstring = subprocess.check_output('/usr/bin/tshark -r temp.pcap -T json',shell=True)
    data = json.loads(jsonstring)

    foundAddresses = []
    foundRSSIs = []

    for d in data:
        l = d['_source']['layers']
        if 'btle' in l and 'btle.target_address' in l['btle']:
          if l['btle']['btle.advertising_address'] == '80:ea:ca:70:00:04':
            foundRSSIs.append(l['nordic_ble']['nordic_ble.rssi'])
            foundAddresses.append(l['btle']['btle.target_address'])

    return foundRSSIs, foundAddresses

def get_peaks(returnData = False):
    try:
      os.remove('temp.pcap')
    except: #will raise exception on missing file.
      pass
      
    try:
      if(returnData):
          print("Reading BLE packets for 10 seconds")
          subprocess.check_output('timeout 10 /usr/bin/xvfb-run /usr/bin/wireshark -i 11 -k -w temp.pcap', shell=True)
      else:
          print("Reading BLE packets for 6 seconds")
          subprocess.check_output('timeout 6 /usr/bin/xvfb-run /usr/bin/wireshark -i 11 -k -w temp.pcap',shell=True)
    except:
      pass
    jsonstring = subprocess.check_output('/usr/bin/tshark -r temp.pcap -T json',shell=True)
    data = json.loads(jsonstring)
    #temp = {'37':[],'38':[],'39':[]}

    foundIDs = []
    peakRSSIs = []
    peakAngles = []
    foundPackets = []
    foundRSSIs = []

    for d_i,d in enumerate(data):
      #try:
        l = d['_source']['layers']
        if 'btle.target_address' not in l['btle']: continue
        if l['btle']['btle.target_address'] == '80:ea:ca:70:00:04':
            if l['btle']['btle.advertising_address'][0] == 'd' and l['btle']['btle.advertising_address'][1] == 'a':
                if l['btle']['btle.advertising_address'][-1] not in foundIDs:
                    foundIDs.append(l['btle']['btle.advertising_address'][-1])
                    peakRSSIs.append(-99)
                    peakAngles.append(0)
                for i in range(len(foundIDs)):
                    if foundIDs[i] == l['btle']['btle.advertising_address'][-1] and int(l['nordic_ble']['nordic_ble.rssi']) > int(peakRSSIs[i]):
                        peakRSSIs[i] = l['nordic_ble']['nordic_ble.rssi']
                        peakAngles[i] = int(l['btle']['btle.advertising_address'][-5] + l['btle']['btle.advertising_address'][-4] + l['btle']['btle.advertising_address'][-2], 16)
                foundPackets.append(l['btle']['btle.advertising_address'])
                foundRSSIs.append(l['nordic_ble']['nordic_ble.rssi'])
                if d_i%500==0: print(l['btle']['btle.advertising_address'], l['nordic_ble']['nordic_ble.rssi'])
        #temp[l['nordic_ble']['nordic_ble.channel']].append(l['nordic_ble']['nordic_ble.rssi'])
    if returnData == False:
        return foundIDs,peakRSSIs,peakAngles
    else:
        return foundIDs, peakRSSIs, peakAngles, foundPackets, foundRSSIs
    
    

def get_gps_position():
    try:
        with serial.Serial('/dev/ttyS0', baudrate=9600, timeout=10) as ser:
            ser.reset_input_buffer()  # flush old data
            start_time = time.time()
            while True:
                if time.time() - start_time > 10:  # 60 second timeout
                    print("GPS timeout - no fix found!")
                    return None
                line = ser.readline().decode('ascii', errors='replace').strip()
                if line.startswith('$GPGGA') or line.startswith('$GNGGA'):
                    msg = pynmea2.parse(line)
                    print(msg)
                    if msg.gps_qual and msg.gps_qual > 0:
                        return {
                            "latitude": msg.latitude,
                            "longitude": msg.longitude
                        }
    except Exception as e:
        print(f"GPS error: {e}")
        return None

#for channel,rssis in temp.items():
#  print(channel,np.mean([int(r) for r in rssis]),np.std([int(r) for r in rssis])/np.sqrt(len(rssis)))
  #except:
  #  print(".")
#parser = argparse.ArgumentParser(description='Checks the transmitters are working.')

