# Wire

Wire is a network monitor for macOS. It shows what’s moving across a network interface on your Mac and flags patterns worth a closer look. It was built for classroom demos, so you can explore the dashboard with simulated traffic or switch to live capture to see what your Mac is doing.

## Get started

You’ll need a Mac with Node.js 22.13 or later. Open Terminal in the project folder and run:

```sh
npm ci --prefix frontend
npm run build
npm start
```

Then open [Wire in your browser](http://127.0.0.1:4174/monitor). Leave Terminal running while you use the app. After the initial install and build, you can run the demo offline. The app runs locally on your Mac.

If port 4174 is already in use, start Wire on a free port with `WIRE_PORT=4180 npm start` and open the address it prints.

## Try the demo

On the **Monitor** page, choose **Demo** and click **Start monitoring**. The chart shows packet counts and how much data is moving. Below it, you can see which protocols are in use, where the most traffic is coming from, and a list of recent packets.

At the default **Presentation** pace, let the demo run for about 30 seconds. You’ll see alerts for a possible port scan, repeated TCP connection starts, a traffic spike, and repeated ping requests. The ping alert is low severity and triggers after 12 echo requests from one source in 10 seconds. Open an alert to see what Wire counted and what threshold triggered it. You can mute the chime from the top bar and still see the alerts.

> **Screenshot placeholder — Monitor dashboard during a demo session**

## Capture live traffic

On **Monitor**, choose **Live capture** and click **Start monitoring**. Open a second Terminal tab in the project folder and run:

```sh
bash scripts/capture.sh
```

Enter your macOS administrator password if prompted. The script uses your Mac’s default network interface and prints its name in Terminal. To pick another interface, add its name to the command, for example `bash scripts/capture.sh en0`. Use the network as you normally would and watch the packet list update. Click **Stop monitoring** when you’re done.

Wire shows details such as IP addresses, protocols, destination ports, and packet sizes. It doesn’t save packet contents.

## Review what happened

Go to **Alerts** to browse detections and filter them by severity. Each alert links back to the session where it happened, so you can check it against the rest of the traffic. An alert marks activity worth investigating. A traffic spike, for example, might come from an ordinary download.

> **Screenshot placeholder — Alert details showing the observed count and threshold**

After stopping a session, open **History** to see its traffic summary and report. Demo and live sessions are labeled so you can tell them apart. You can download a CSV or use **Print / Save PDF** to keep a copy of the report. In **Settings**, you can change the demo pace, choose which alerts pop up, adjust what triggers a detection, and set how long Wire keeps finished sessions.
