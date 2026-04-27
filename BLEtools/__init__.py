import numpy as np
import os
import subprocess
import json

def get_peaks():
    try:
      os.remove('temp.pcap')
    except: #will raise exception on missing file.
      pass
      
    try:
      subprocess.check_output('timeout 6 /usr/bin/xvfb-run /usr/bin/wireshark -i 11 -k -w temp.pcap',shell=True)
    except:
      pass
    jsonstring = subprocess.check_output('/usr/bin/tshark -r temp.pcap -T json',shell=True)
    data = json.loads(jsonstring)
    #temp = {'37':[],'38':[],'39':[]}

    foundIDs = []
    peakRSSIs = []
    peakAngles = []

    for d in data:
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
                print(l['btle']['btle.advertising_address'], l['nordic_ble']['nordic_ble.rssi'])
        #temp[l['nordic_ble']['nordic_ble.channel']].append(l['nordic_ble']['nordic_ble.rssi'])

    return foundIDs,peakRSSIs,peakAngles
    
    

#for channel,rssis in temp.items():
#  print(channel,np.mean([int(r) for r in rssis]),np.std([int(r) for r in rssis])/np.sqrt(len(rssis)))
  #except:
  #  print(".")
#parser = argparse.ArgumentParser(description='Checks the transmitters are working.')

