#!/bin/bash

echo "Running WHOIS..."
whois $1

echo "Running Nmap..."
nmap -F $1

echo "Checking typo domains..."cd 
urlcrazy $1