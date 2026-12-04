#!/usr/bin/env python3
"""DHT-11 reader for the Pi (Linux dht11 driver, dtoverlay=dht11,gpiopin=17).
Keeps /dev/shm/cps_sensor.txt holding the latest temperature in degrees C, so
mb_server --sensor file:/dev/shm/cps_sensor.txt can serve it in register 1.
A failed read keeps the last good value. Run on the Pi:
  nohup python3 scripts/dht11_reader.py > ~/sensor_reader.log 2>&1 &
"""
import glob, os, time

OUT = "/dev/shm/cps_sensor.txt"   # RAM, so no SD-card wear
PERIOD_S = 2.0                    # the DHT-11 needs about 1-2 s between reads


def find_device():
    for d in glob.glob("/sys/bus/iio/devices/iio:device*"):
        try:
            if open(os.path.join(d, "name")).read().strip().startswith("dht11"):
                return d
        except OSError:
            pass
    raise SystemExit("no dht11 device: is dtoverlay=dht11,gpiopin=17 in /boot/firmware/config.txt?")


dev = find_device()
print("reading", dev, flush=True)
while True:
    try:
        c = int(open(os.path.join(dev, "in_temp_input")).read()) / 1000.0
        if -10 <= c <= 60:   # ignore impossible values
            with open(OUT + ".tmp", "w") as f:
                f.write(f"{c:.1f}\n")
            os.replace(OUT + ".tmp", OUT)   # the server never sees a half-written file
    except OSError as e:
        print("read failed (normal now and then):", e, flush=True)
    time.sleep(PERIOD_S)
