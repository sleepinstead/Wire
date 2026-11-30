export const legalPages = [
  {
    path: "/privacy",
    label: "Privacy",
    title: "Privacy policy",
    description: "How Wire handles information on the computer where it runs.",
    sections: [
      ["What Wire processes", "Live Capture reads packet metadata from the selected interface, including IP addresses, protocols, sizes, and destination ports when available. The app uses these details to summarize traffic and flag patterns. It does not save packet contents. Demo sessions use simulated data."],
      ["SSH authentication logs", "During a live session, Wire checks local SSH authentication logs for failed logins. A saved SSH alert includes the source IP, time, and failure count. Wire does not save the raw authentication log or the usernames in it."],
      ["What stays on this computer", "Wire stores session summaries, alerts, and capture settings in a local database. The browser stores preferences such as theme and default capture mode, along with the Monitor page’s scroll position for reloads. The local app does not send captured data to a cloud service."],
      ["Your choices", "Start and stop capture from Monitor. In Settings, you can change how long finished sessions are kept and clear recorded data after monitoring stops. You can clear browser preferences through your browser’s site data controls. CSV files and PDFs you save are separate copies."],
    ],
  },
  {
    path: "/terms",
    label: "Terms",
    title: "Terms of use",
    description: "Guidelines for using Wire to monitor and review network activity.",
    sections: [
      ["Use Live Capture with permission", "Capture traffic only on interfaces and networks you’re authorized to monitor. Follow the rules of the organization or network owner. Use Demo when you want to explore the app without capturing real traffic."],
      ["Review alerts in context", "An alert means activity crossed a configured threshold. It can come from ordinary traffic and does not prove an attack. Review the underlying session and other available evidence before taking action."],
      ["Handle reports responsibly", "Reports can contain network addresses and activity details. Review them before sharing and limit access to people who are authorized to see that information."],
    ],
  },
  {
    path: "/data-handling",
    label: "Data handling",
    title: "Data handling",
    description: "Where to find, export, and remove your recordings.",
    sections: [
      ["During a session", "The Monitor page shows recent packets from the active session. Wire keeps that packet list in memory and saves traffic totals and alerts to the local database."],
      ["After a session", "Open History to review finished sessions and export their data. The default retention setting is 30 days. Wire checks for expired sessions when the server starts, when a new session begins, and when settings are saved."],
      ["Clearing recordings", "Stop monitoring, then open Settings and choose Clear database under Storage. This removes saved sessions, traffic summaries, and alerts from Wire. Delete any exported copies separately if you no longer need them."],
    ],
  },
] as const;
