"""Reuse bounded transactional journal with a distinct portfolio policy schema."""
from .paper_journal import Journal
from .portfolio import Portfolio,PortfolioPolicy

class PortfolioJournal(Journal):
    policy_type=PortfolioPolicy
    book_type=Portfolio
