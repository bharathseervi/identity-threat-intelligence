
import pandas as pd

def load_data():
    ad = pd.read_csv("data/ad.csv")
    aws = pd.read_csv("data/aws.csv")
    okta = pd.read_csv("data/okta.csv")
    return ad, aws, okta