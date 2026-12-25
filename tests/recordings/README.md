# The recordings

Each file holds the Windows events of one attack, or of an ordinary day. [recordings.json](../recordings.json) says what happens in it, and what each rule should say about it.

- **this-lab** was recorded in this lab, on Windows Server 2025, while the attacks in [kali/attacks](../../kali/attacks) were running.
- **other-networks** comes from [splunk/attack_data](https://github.com/splunk/attack_data), Splunk's library of recorded attacks, under the [Apache License 2.0](other-networks/LICENSE). Changed: only the events that this lab collects are kept, sorted by time.
