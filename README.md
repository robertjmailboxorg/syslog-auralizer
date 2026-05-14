syslog-auralizer

This project is developed on Codeberg and mirrored to GitHub.

This script was inspired by an old idea — turning system logs into sound. As a complement to Zabbix and other monitoring tools, syslog-auralizer provides real-time auditory feedback on your infrastructure's state.

It runs on the central syslog server, parsing incoming log messages and mapping specific events (e.g., emerg, alert, warning) to distinct sounds. The resulting audio stream is sent to an Icecast server, so you can listen to your infrastructure’s “heartbeat” from anywhere — just tune in with any audio player.

This way, you can hear when something goes wrong — even before alerts fire.

It is a rewrite of https://github.com/the-real-neil/peep, inspired by https://www.usenix.org/legacy/publications/library/proceedings/lisa2000/full_papers/gilfix/gilfix_html/index.html.

Developed on FreeBSD using Python 3.11.

For my setup, I stream to an Icecast server using ffmpeg.

cd /opt/peep/syslog-auralizer

python3.11 auralizer.py \
  --config config/rules.yaml \
  --log /var/log/messages \
  --log /var/log/maillog \
  --log /var/log/info \
  --log /var/log/emerg:config/rules_emerg.yaml \
  --log /var/log/alert:config/rules_alert.yaml \
  --log /var/log/warning:config/rules_warning.yaml \
  | ffmpeg -loglevel error -f s16le -ar 44100 -ac 2 -i pipe:0 \
      -c:a libmp3lame -b:a 128k -f mp3 \
      "icecast://source:foobar@icecastserver.example.com/peep"

Bug reports, suggestions, and questions should be submitted via the issue tracker on Codeberg.

Pull requests are welcome — please fork the repository on Codeberg and open your PR there. 

