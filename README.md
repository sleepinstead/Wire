# Wire

Wire is a local network monitor for macOS and Ubuntu. Use it to see real traffic from your computer or try the simulated demo.

## Get started

You’ll need Node.js 22.13 or later, npm, Bash, and awk. On Ubuntu, run `sudo apt install bash mawk iproute2 tcpdump` to install the system tools.

From the project folder, run:

```sh
npm run dev
```

Open the address printed in your terminal, usually [localhost:4173/monitor](http://127.0.0.1:4173/monitor). Leave the terminal running while you use Wire.

If the backend port 4174 is already in use, run `WIRE_PORT=4180 npm run dev` to use a free backend port.

## Try the demo

Choose **Demo** on the Monitor page and click **Start monitoring**. At the default pace, give it about 40 seconds to see simulated traffic alerts and failed SSH logins. Open any alert to see what triggered it.

## Capture live traffic

On **Monitor**, choose **Live capture** and click **Start monitoring**. Open a second Terminal tab in the project folder and run:

```sh
bash scripts/capture.sh
```

Enter your password if prompted. Wire uses your default network interface. To choose another, list the interfaces with `tcpdump -D` and pass its name to the script, as in `bash scripts/capture.sh en0`. Click **Stop monitoring** when you’re done.

Wire shows details such as IP addresses, protocols, destination ports, and packet sizes. It doesn’t save packet contents.

During a live session, Wire also watches the local SSH server’s authentication logs. It raises a High alert after five failed password or keyboard-interactive logins from one IP within 60 seconds. Ubuntu uses the system journal and macOS uses the unified log. Wire needs read access to those logs and can only count entries with a visible source IP. Demo uses invented events and makes no login requests.

## Review what happened

Use **Alerts** to review detections and filter by severity. In **History**, open a finished session to see its report, download a CSV, or save a PDF. **Settings** lets you adjust the demo pace, alert preferences, and how long recordings are kept.

Each alert has a risk score from 0 to 100. It starts at the rule’s baseline, adds up to 10 points when the observed count exceeds the threshold, and adds 15 points for each of up to two other rules that fired for the same source in the same session over the previous 60 seconds. Change the baselines for new alerts under **Settings → Risk scoring**. Older alerts without a saved score use the default baseline and threshold adjustment.
