# CloudFPGA
Research Project
This folder contains my research work.
It includes all the main Python files, experiments, and test scripts used during development.
What this project is about
This research focuses on building and testing secure communication between multiple nodes using encryption and cloud-like identifiers.
It also explores how each node can have a unique ID and MAC address to simulate real cloud virtual machines.
Files


vpn_node.py – main file that runs each VPN node


vpn_common.py – shared functions for encryption, hashing, and communication


test_network.py – stress test script that runs many nodes and logs communication


README.md – this file


How to run


Open a terminal in the project folder


Run the node script, for example:
python vpn_node.py --name A --listen 127.0.0.1:5001 --peer 127.0.0.1:5002 --vlan 100



To test with multiple nodes, run test_network.py.


Notes
This is part of an ongoing research project exploring secure, scalable virtual private networks for distributed systems.