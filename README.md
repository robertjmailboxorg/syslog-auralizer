syslog-auralizer

Rewrite of https://github.com/the-real-neil/peep, inspired by https://www.usenix.org/legacy/publications/library/proceedings/lisa2000/full_papers/gilfix/gilfix_html/index.html .

I developped this script on FreeBSD, using python 3.11.

For my setup I stream to my icecast server using ffmpeg.

To run, use

cd /opt/peep/syslog-auralizer

python3.11 auralizer_v202605131627.py \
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
.
